import { Boom } from '@hapi/boom'
import { randomBytes } from 'crypto'
import { proto } from '../../WAProto/index.js'
import type { AuthenticationCreds, WebAuthnPublicKey, WebAuthnResponse } from '../Types'
import type { BaileysEventEmitter } from '../Types/Events'
import { type BinaryNode, getBinaryNodeChildBuffer, getBinaryNodeChildString, S_WHATSAPP_NET } from '../WABinary'
import { hmacSign } from './crypto'
import type { ILogger } from './logger'
import {
	decodePrimaryEphemeralIdentity,
	deriveEncryptionKey,
	deriveHandoffKey,
	deriveVerificationCode,
	encryptPairingRequest,
	generateCompanionEphemeralIdentity,
	HANDOFF_KEY_TTL_MS,
	type PasskeyCompanionEphemeralIdentity
} from './passkey-crypto'

export const PASSKEY_PROLOGUE_NOTIFICATION = 'passkey_prologue_request'
export const PASSKEY_CONTINUATION_NOTIFICATION = 'crsc_continuation'

type LinkingState = {
	companion: PasskeyCompanionEphemeralIdentity
	ref: string
	deviceType: proto.DeviceProps.PlatformType
	skipHandoffUX: boolean
	encryptionKey?: Uint8Array
}

export interface PasskeyHandlerOptions {
	logger: ILogger
	query: (node: BinaryNode, timeoutMs?: number) => Promise<BinaryNode>
	getCreds: () => AuthenticationCreds
	updateCreds: (update: Partial<AuthenticationCreds>) => void
	emit: BaileysEventEmitter['emit']
	deviceType: proto.DeviceProps.PlatformType
}

export const makePasskeyHandler = (opts: PasskeyHandlerOptions) => {
	const { logger, query, getCreds, updateCreds, emit, deviceType } = opts

	let linkingCache: LinkingState | null = null
	let handoffKey: { hmac: Uint8Array; ts: number } | null = null
	let advSecretBackup: string | null = null

	const mdIq = (type: string, content: BinaryNode[]): BinaryNode => ({
		tag: 'iq',
		attrs: { to: S_WHATSAPP_NET, type, xmlns: 'md' },
		content
	})

	const getPasskeyRequestOptions = async (): Promise<WebAuthnPublicKey> => {
		const resp = await query(mdIq('get', [{ tag: 'passkey_request_options', attrs: {} }]))
		const buf = getBinaryNodeChildBuffer(resp, 'passkey_request_options')
		if (!buf) {
			throw new Boom('missing passkey_request_options in md response', { statusCode: 400 })
		}

		return JSON.parse(Buffer.from(buf).toString('utf-8')) as WebAuthnPublicKey
	}

	const getRef = async (): Promise<string> => {
		const resp = await query(mdIq('get', [{ tag: 'ref', attrs: {} }]))
		const ref = getBinaryNodeChildString(resp, 'ref')
		if (!ref) {
			throw new Boom('missing ref in md response', { statusCode: 400 })
		}

		return ref
	}

	const handlePrologueNotification = async (node: BinaryNode): Promise<void> => {
		const creds = getCreds()
		// snapshot the current secret BEFORE deriving the handoff key or rotating it
		advSecretBackup = creds.advSecretKey
		handoffKey = { hmac: deriveHandoffKey(creds.advSecretKey), ts: Date.now() }
		updateCreds({ advSecretKey: randomBytes(32).toString('base64') })

		emit('connection.update', { passkeyRequired: true })

		let publicKey: WebAuthnPublicKey
		const buf = getBinaryNodeChildBuffer(node, 'passkey_request_options')
		try {
			if (!buf) {
				throw new Error('no passkey_request_options child')
			}

			publicKey = JSON.parse(Buffer.from(buf).toString('utf-8')) as WebAuthnPublicKey
		} catch (err) {
			logger.warn({ err }, 'failed to parse inline passkey_request_options, fetching fresh')
			publicKey = await getPasskeyRequestOptions()
		}

		emit('passkey.request', { publicKey })
	}

	const sendResponse = async (response: WebAuthnResponse): Promise<void> => {
		if (linkingCache) {
			throw new Boom('passkey linking already in progress', { statusCode: 400 })
		}

		const webauthnAssertion = Buffer.from(JSON.stringify(response), 'utf-8')
		const credentialId = Buffer.from(response.rawId, 'base64url')

		const ref = await getRef()
		const companion = generateCompanionEphemeralIdentity({ ref, deviceType })

		let proof: Buffer | undefined
		if (handoffKey && Date.now() - handoffKey.ts < HANDOFF_KEY_TTL_MS) {
			proof = hmacSign(companion.prologuePayloadBytes, handoffKey.hmac)
		}

		const skipHandoffUX = proof !== undefined

		const children: BinaryNode[] = [
			{ tag: 'credential_id', attrs: {}, content: credentialId },
			{ tag: 'webauthn_assertion', attrs: {}, content: webauthnAssertion },
			{ tag: 'prologue_payload', attrs: {}, content: companion.prologuePayloadBytes }
		]
		if (proof) {
			children.push({ tag: 'pairing_handoff_proof', attrs: {}, content: proof })
		}

		// commit the session BEFORE the query so a racing continuation finds state (footgun 13)
		linkingCache = { companion, ref, deviceType, skipHandoffUX }
		handoffKey = null

		try {
			await query(mdIq('set', [{ tag: 'passkey_prologue', attrs: {}, content: children }]))
		} catch (err) {
			linkingCache = null
			throw err
		}
	}

	const handleContinuationNotification = async (node: BinaryNode): Promise<void> => {
		if (!linkingCache) {
			throw new Boom('received passkey continuation without an active session', { statusCode: 400 })
		}

		const primaryBuf = getBinaryNodeChildBuffer(node, 'primary_ephemeral_identity')
		if (!primaryBuf) {
			throw new Boom('missing primary_ephemeral_identity in continuation', { statusCode: 400 })
		}

		const primary = decodePrimaryEphemeralIdentity(primaryBuf)

		await query(mdIq('set', [{ tag: 'companion_nonce', attrs: {}, content: linkingCache.companion.companionNonce }]))

		const encryptionKey = deriveEncryptionKey({
			companionPrivKey: linkingCache.companion.keyPair.private,
			primaryPublicKey: primary.publicKey,
			deviceType: linkingCache.deviceType,
			ref: linkingCache.ref
		})

		const rawCode = deriveVerificationCode(linkingCache.companion.companionNonce, primary)
		const code = `${rawCode.slice(0, 4)}-${rawCode.slice(4)}`

		linkingCache.encryptionKey = encryptionKey

		// never auto-confirm: the app decides when to call sendConfirmation (footgun 6)
		emit('passkey.confirmation', { code, skipHandoffUX: linkingCache.skipHandoffUX })
	}

	const sendConfirmation = async (): Promise<void> => {
		if (!linkingCache?.encryptionKey) {
			throw new Boom('no active passkey confirmation to send', { statusCode: 400 })
		}

		const creds = getCreds()
		const plaintext = proto.PairingRequest.encode({
			companionPublicKey: creds.noiseKey.public,
			companionIdentityKey: creds.signedIdentityKey.public,
			advSecret: Buffer.from(creds.advSecretKey, 'base64')
		}).finish()

		const envelope = encryptPairingRequest(linkingCache.encryptionKey, plaintext)

		await query(mdIq('set', [{ tag: 'encrypted_pairing_request', attrs: {}, content: envelope }]))

		// commit: the rotated adv secret is now the definitive one
		linkingCache = null
		advSecretBackup = null
	}

	const clear = (): void => {
		if (advSecretBackup !== null) {
			updateCreds({ advSecretKey: advSecretBackup })
		}

		advSecretBackup = null
		linkingCache = null
		handoffKey = null
	}

	const handleNotification = async (node: BinaryNode): Promise<void> => {
		try {
			switch (node.attrs.type) {
				case PASSKEY_PROLOGUE_NOTIFICATION:
					await handlePrologueNotification(node)
					break
				case PASSKEY_CONTINUATION_NOTIFICATION:
					await handleContinuationNotification(node)
					break
				default:
					logger.warn({ type: node.attrs.type }, 'unhandled passkey notification type')
			}
		} catch (error) {
			const continuation = node.attrs.type === PASSKEY_CONTINUATION_NOTIFICATION
			emit('passkey.error', { error: error as Error, continuation })
			clear()
		}
	}

	return {
		getPasskeyRequestOptions,
		sendResponse,
		sendConfirmation,
		handleNotification,
		clear
	}
}

export type PasskeyHandler = ReturnType<typeof makePasskeyHandler>

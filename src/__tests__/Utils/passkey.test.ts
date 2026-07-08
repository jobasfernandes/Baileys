import { Boom } from '@hapi/boom'
import { randomBytes } from 'crypto'
import { proto } from '../../../WAProto/index.js'
import type { AuthenticationCreds, WebAuthnResponse } from '../../Types'
import type { BaileysEventEmitter } from '../../Types/Events'
import { aesDecryptGCM, Curve } from '../../Utils/crypto'
import type { ILogger } from '../../Utils/logger'
import {
	makePasskeyHandler,
	PASSKEY_CONTINUATION_NOTIFICATION,
	PASSKEY_PROLOGUE_NOTIFICATION
} from '../../Utils/passkey'
import { deriveEncryptionKey, deriveVerificationCode } from '../../Utils/passkey-crypto'
import type { BinaryNode } from '../../WABinary'

const TEST_REF = 'test-ref-123'
const TEST_OPTIONS = {
	challenge: Buffer.from('challenge').toString('base64url'),
	rpId: 'whatsapp.com',
	allowCredentials: [],
	userVerification: 'required'
}

const makeSetup = () => {
	const noiseKey = Curve.generateKeyPair()
	const signedIdentityKey = Curve.generateKeyPair()
	const originalAdvSecret = randomBytes(32).toString('base64')
	let advSecretKey = originalAdvSecret

	const sentQueries: BinaryNode[] = []
	const events: { event: string; arg: Record<string, unknown> }[] = []
	const deviceType = proto.DeviceProps.PlatformType.CHROME

	const query = async (node: BinaryNode): Promise<BinaryNode> => {
		sentQueries.push(node)
		const firstChild = (node.content as BinaryNode[])[0]!
		switch (firstChild.tag) {
			case 'ref':
				return { tag: 'iq', attrs: {}, content: [{ tag: 'ref', attrs: {}, content: TEST_REF }] }
			case 'passkey_request_options':
				return {
					tag: 'iq',
					attrs: {},
					content: [
						{ tag: 'passkey_request_options', attrs: {}, content: Buffer.from(JSON.stringify(TEST_OPTIONS), 'utf-8') }
					]
				}
			case 'passkey_prologue':
			case 'companion_nonce':
			case 'encrypted_pairing_request':
				return { tag: 'iq', attrs: {}, content: [] }
			default:
				throw new Boom(`unexpected query child ${firstChild.tag}`, { statusCode: 500 })
		}
	}

	const getCreds = (): AuthenticationCreds =>
		({ noiseKey, signedIdentityKey, advSecretKey }) as unknown as AuthenticationCreds
	const updateCreds = (update: Partial<AuthenticationCreds>) => {
		if (typeof update.advSecretKey === 'string') {
			advSecretKey = update.advSecretKey
		}
	}

	const emit = ((event: string, arg: Record<string, unknown>) => {
		events.push({ event, arg })
		return true
	}) as unknown as BaileysEventEmitter['emit']

	const logger = {
		level: 'silent',
		child: () => logger,
		trace: () => {},
		debug: () => {},
		info: () => {},
		warn: () => {},
		error: () => {}
	} as unknown as ILogger

	const handler = makePasskeyHandler({ logger, query, getCreds, updateCreds, emit, deviceType })

	return {
		handler,
		sentQueries,
		events,
		getAdvSecret: () => advSecretKey,
		originalAdvSecret,
		noiseKey,
		signedIdentityKey,
		deviceType
	}
}

describe('makePasskeyHandler: request options', () => {
	it('exposes getPasskeyRequestOptions', () => {
		const { handler } = makeSetup()
		expect(typeof handler.getPasskeyRequestOptions).toBe('function')
	})

	it('fetches and parses passkey request options via an md get iq', async () => {
		const { handler, sentQueries } = makeSetup()
		const options = await handler.getPasskeyRequestOptions()

		expect(options).toEqual(TEST_OPTIONS)

		const iq = sentQueries[0]!
		expect(iq.tag).toBe('iq')
		expect(iq.attrs).toMatchObject({ to: '@s.whatsapp.net', type: 'get', xmlns: 'md' })
		expect((iq.content as BinaryNode[])[0]!.tag).toBe('passkey_request_options')
	})
})

const makePrologueNode = (): BinaryNode => ({
	tag: 'notification',
	attrs: { type: PASSKEY_PROLOGUE_NOTIFICATION },
	content: [{ tag: 'passkey_request_options', attrs: {}, content: Buffer.from(JSON.stringify(TEST_OPTIONS), 'utf-8') }]
})

const CRED_RAW_ID = Buffer.from('credential-raw-id').toString('base64url')
const makeResponse = (): WebAuthnResponse => ({
	id: 'cred-id',
	rawId: CRED_RAW_ID,
	type: 'public-key',
	response: {
		clientDataJSON: Buffer.from('client-data').toString('base64url'),
		authenticatorData: Buffer.from('auth-data').toString('base64url'),
		signature: Buffer.from('signature').toString('base64url'),
		userHandle: null
	}
})

describe('makePasskeyHandler: prologue notification', () => {
	it('rotates advSecretKey and emits connection.update + passkey.request', async () => {
		const setup = makeSetup()
		await setup.handler.handleNotification(makePrologueNode())

		expect(setup.getAdvSecret()).not.toBe(setup.originalAdvSecret)
		expect(Buffer.from(setup.getAdvSecret(), 'base64')).toHaveLength(32)

		expect(setup.events.find(e => e.event === 'connection.update')?.arg).toMatchObject({ passkeyRequired: true })
		expect(setup.events.find(e => e.event === 'passkey.request')?.arg.publicKey).toEqual(TEST_OPTIONS)
	})
})

describe('makePasskeyHandler: sendResponse', () => {
	it('sends a passkey_prologue iq: credential_id=bytes(rawId), webauthn_assertion=JSON, fresh handoff proof', async () => {
		const setup = makeSetup()
		await setup.handler.handleNotification(makePrologueNode())
		const response = makeResponse()
		await setup.handler.sendResponse(response)

		const iq = setup.sentQueries.find(q => (q.content as BinaryNode[])[0]?.tag === 'passkey_prologue')
		expect(iq).toBeDefined()
		expect(iq!.attrs).toMatchObject({ to: '@s.whatsapp.net', type: 'set', xmlns: 'md' })

		const prologue = (iq!.content as BinaryNode[])[0]!
		const children = prologue.content as BinaryNode[]
		expect(children.map(c => c.tag)).toEqual(
			expect.arrayContaining(['credential_id', 'webauthn_assertion', 'prologue_payload', 'pairing_handoff_proof'])
		)

		// footgun 2: fields not swapped, distinct sentinels
		const credId = children.find(c => c.tag === 'credential_id')!.content as Buffer
		expect(Buffer.from(credId).equals(Buffer.from(CRED_RAW_ID, 'base64url'))).toBe(true)
		const assertion = children.find(c => c.tag === 'webauthn_assertion')!.content as Buffer
		expect(JSON.parse(Buffer.from(assertion).toString('utf-8'))).toEqual(response)

		const payloadNode = children.find(c => c.tag === 'prologue_payload')!
		const decoded = proto.ProloguePayload.decode(payloadNode.content as Uint8Array)
		const companionId = proto.CompanionEphemeralIdentity.decode(decoded.companionEphemeralIdentity!)
		expect(companionId.publicKey).toHaveLength(32)
	})

	it('throws Boom 400 if a linking session is already active', async () => {
		const setup = makeSetup()
		await setup.handler.handleNotification(makePrologueNode())
		await setup.handler.sendResponse(makeResponse())

		await expect(setup.handler.sendResponse(makeResponse())).rejects.toMatchObject({ output: { statusCode: 400 } })
	})
})

const runToContinuation = async () => {
	const setup = makeSetup()
	await setup.handler.handleNotification(makePrologueNode())
	await setup.handler.sendResponse(makeResponse())

	// recover the companion public key the handler committed inside the prologue payload
	const prologueIq = setup.sentQueries.find(q => (q.content as BinaryNode[])[0]?.tag === 'passkey_prologue')!
	const prologueChildren = (prologueIq.content as BinaryNode[])[0]!.content as BinaryNode[]
	const payloadNode = prologueChildren.find(c => c.tag === 'prologue_payload')!
	const decodedPayload = proto.ProloguePayload.decode(payloadNode.content as Uint8Array)
	const companionPub = Buffer.from(
		proto.CompanionEphemeralIdentity.decode(decodedPayload.companionEphemeralIdentity!).publicKey!
	)

	// act as the primary device
	const primaryKeyPair = Curve.generateKeyPair()
	const primaryNonce = randomBytes(32)
	const primaryIdentityBytes = proto.PrimaryEphemeralIdentity.encode({
		publicKey: primaryKeyPair.public,
		nonce: primaryNonce
	}).finish()

	const continuationNode: BinaryNode = {
		tag: 'notification',
		attrs: { type: PASSKEY_CONTINUATION_NOTIFICATION },
		content: [{ tag: 'primary_ephemeral_identity', attrs: {}, content: Buffer.from(primaryIdentityBytes) }]
	}

	await setup.handler.handleNotification(continuationNode)

	return { setup, companionPub, primaryKeyPair, primaryNonce }
}

describe('makePasskeyHandler: continuation', () => {
	it('sends companion_nonce and emits a hyphenated code matching primary-side derivation', async () => {
		const { setup, primaryKeyPair, primaryNonce } = await runToContinuation()

		const nonceIq = setup.sentQueries.find(q => (q.content as BinaryNode[])[0]?.tag === 'companion_nonce')!
		expect(nonceIq.attrs).toMatchObject({ to: '@s.whatsapp.net', type: 'set', xmlns: 'md' })
		const companionNonce = (nonceIq.content as BinaryNode[])[0]!.content as Buffer

		const raw = deriveVerificationCode(companionNonce, {
			publicKey: Buffer.from(primaryKeyPair.public),
			nonce: primaryNonce
		})
		expect(raw).not.toContain('-')
		const expectedCode = `${raw.slice(0, 4)}-${raw.slice(4)}`

		const confEvt = setup.events.find(e => e.event === 'passkey.confirmation')!
		expect(confEvt.arg.code).toBe(expectedCode)
		expect(confEvt.arg.skipHandoffUX).toBe(true)
	})

	it('does NOT auto-send the encrypted_pairing_request (caller drives confirmation)', async () => {
		const { setup } = await runToContinuation()
		expect(
			setup.sentQueries.find(q => (q.content as BinaryNode[])[0]?.tag === 'encrypted_pairing_request')
		).toBeUndefined()
	})
})

describe('makePasskeyHandler: sendConfirmation', () => {
	it('encrypts the pairing request so the primary can recover companion keys and the rotated adv secret', async () => {
		const { setup, companionPub, primaryKeyPair } = await runToContinuation()

		await setup.handler.sendConfirmation()

		const envIq = setup.sentQueries.find(q => (q.content as BinaryNode[])[0]?.tag === 'encrypted_pairing_request')!
		const envelopeBytes = (envIq.content as BinaryNode[])[0]!.content as Uint8Array
		const envelope = proto.EncryptedPairingRequest.decode(envelopeBytes)

		// primary derives the same key via symmetric ECDH (deviceType + ref must match)
		const encryptionKey = deriveEncryptionKey({
			companionPrivKey: primaryKeyPair.private,
			primaryPublicKey: companionPub,
			deviceType: setup.deviceType,
			ref: TEST_REF
		})
		const plaintext = aesDecryptGCM(envelope.encryptedPayload!, encryptionKey, envelope.iv!, Buffer.alloc(0))
		const pairing = proto.PairingRequest.decode(plaintext)

		expect(Buffer.from(pairing.companionPublicKey!)).toEqual(Buffer.from(setup.noiseKey.public))
		expect(Buffer.from(pairing.companionIdentityKey!)).toEqual(Buffer.from(setup.signedIdentityKey.public))
		// footgun 1: the advSecret sent is the ROTATED value (current creds), not the original
		expect(Buffer.from(pairing.advSecret!).toString('base64')).toBe(setup.getAdvSecret())
		expect(pairing.advSecret).toHaveLength(32)
	})
})

describe('makePasskeyHandler: errors and abort', () => {
	it('throws Boom 400 from sendConfirmation with no active session', async () => {
		const { handler } = makeSetup()
		await expect(handler.sendConfirmation()).rejects.toMatchObject({ output: { statusCode: 400 } })
	})

	it('throws Boom 400 from sendConfirmation before a continuation derives a key', async () => {
		const { handler } = makeSetup()
		await handler.handleNotification(makePrologueNode())
		await handler.sendResponse(makeResponse())
		await expect(handler.sendConfirmation()).rejects.toMatchObject({ output: { statusCode: 400 } })
	})

	it('restores the original advSecretKey when clear aborts a rotated session', async () => {
		const setup = makeSetup()
		await setup.handler.handleNotification(makePrologueNode())
		expect(setup.getAdvSecret()).not.toBe(setup.originalAdvSecret)

		setup.handler.clear()
		expect(setup.getAdvSecret()).toBe(setup.originalAdvSecret)
	})

	it('emits passkey.error with continuation=true and clears when continuation arrives with no session', async () => {
		const setup = makeSetup()
		const continuationNode: BinaryNode = {
			tag: 'notification',
			attrs: { type: PASSKEY_CONTINUATION_NOTIFICATION },
			content: [{ tag: 'primary_ephemeral_identity', attrs: {}, content: Buffer.from([1, 2, 3]) }]
		}

		await expect(setup.handler.handleNotification(continuationNode)).resolves.toBeUndefined()

		const errEvt = setup.events.find(e => e.event === 'passkey.error')
		expect(errEvt).toBeDefined()
		expect(errEvt!.arg.continuation).toBe(true)
		expect(errEvt!.arg.error).toBeInstanceOf(Boom)
	})
})

// APPEND-BELOW

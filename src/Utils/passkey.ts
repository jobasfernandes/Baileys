import { Boom } from '@hapi/boom'
import { proto } from '../../WAProto/index.js'
import type { AuthenticationCreds, WebAuthnPublicKey } from '../Types'
import type { BaileysEventEmitter } from '../Types/Events'
import { type BinaryNode, getBinaryNodeChildBuffer, S_WHATSAPP_NET } from '../WABinary'
import type { ILogger } from './logger'

export const PASSKEY_PROLOGUE_NOTIFICATION = 'passkey_prologue_request'
export const PASSKEY_CONTINUATION_NOTIFICATION = 'crsc_continuation'

export interface PasskeyHandlerOptions {
	logger: ILogger
	query: (node: BinaryNode, timeoutMs?: number) => Promise<BinaryNode>
	getCreds: () => AuthenticationCreds
	updateCreds: (update: Partial<AuthenticationCreds>) => void
	emit: BaileysEventEmitter['emit']
	deviceType: proto.DeviceProps.PlatformType
}

export const makePasskeyHandler = (opts: PasskeyHandlerOptions) => {
	const { query } = opts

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

	return {
		getPasskeyRequestOptions
	}
}

export type PasskeyHandler = ReturnType<typeof makePasskeyHandler>

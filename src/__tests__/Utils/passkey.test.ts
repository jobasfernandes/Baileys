import { Boom } from '@hapi/boom'
import { randomBytes } from 'crypto'
import { proto } from '../../../WAProto/index.js'
import type { AuthenticationCreds, WebAuthnResponse } from '../../Types'
import type { BaileysEventEmitter } from '../../Types/Events'
import { Curve } from '../../Utils/crypto'
import type { ILogger } from '../../Utils/logger'
import {
	makePasskeyHandler,
	PASSKEY_CONTINUATION_NOTIFICATION,
	PASSKEY_PROLOGUE_NOTIFICATION
} from '../../Utils/passkey'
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

// eslint-disable-next-line @typescript-eslint/no-unused-vars
const _unusedInThisTask: unknown = {
	PASSKEY_CONTINUATION_NOTIFICATION,
	PASSKEY_PROLOGUE_NOTIFICATION,
	_r: null as unknown as WebAuthnResponse
}

// APPEND-BELOW

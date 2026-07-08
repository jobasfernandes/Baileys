import { Boom } from '@hapi/boom'
import { randomBytes } from 'crypto'
import { proto } from '../../WAProto/index.js'
import type { KeyPair } from '../Types'
import { aesEncryptGCM, Curve, hkdf, sha256 } from './crypto'
import { bytesToCrockford } from './generics'

const NONCE_BYTES = 32
const VERIFICATION_CODE_BYTES = 5
const GCM_IV_BYTES = 12
const ENCRYPTION_KEY_BYTES = 32
const EPHEMERAL_PUBLIC_KEY_BYTES = 32
const ENCRYPTION_KEY_INFO = 'Pairing Information Encryption Key'
const HANDOFF_KEY_INFO = 'shortcake-passkey-handoff-v1'
export const HANDOFF_KEY_TTL_MS = 5 * 60 * 1000

export interface PasskeyCompanionEphemeralIdentity {
	keyPair: KeyPair
	companionNonce: Buffer
	companionEphemeralIdentityBytes: Uint8Array
	commitmentHash: Buffer
	prologuePayloadBytes: Uint8Array
}

export interface PasskeyPrimaryEphemeralIdentity {
	publicKey: Uint8Array
	nonce: Uint8Array
}

export const generateCompanionEphemeralIdentity = ({
	ref,
	deviceType
}: {
	ref: string
	deviceType: proto.DeviceProps.PlatformType
}): PasskeyCompanionEphemeralIdentity => {
	const keyPair = Curve.generateKeyPair()
	const companionNonce = randomBytes(NONCE_BYTES)
	const companionEphemeralIdentityBytes = proto.CompanionEphemeralIdentity.encode({
		publicKey: keyPair.public,
		deviceType,
		ref
	}).finish()
	const commitmentHash = sha256(Buffer.concat([companionEphemeralIdentityBytes, companionNonce]))
	const prologuePayloadBytes = proto.ProloguePayload.encode({
		companionEphemeralIdentity: companionEphemeralIdentityBytes,
		commitment: { hash: commitmentHash }
	}).finish()
	return { keyPair, companionNonce, companionEphemeralIdentityBytes, commitmentHash, prologuePayloadBytes }
}

export const decodePrimaryEphemeralIdentity = (bytes: Uint8Array): PasskeyPrimaryEphemeralIdentity => {
	const decoded = proto.PrimaryEphemeralIdentity.decode(bytes)
	const { publicKey, nonce } = decoded
	if (!publicKey || publicKey.length !== EPHEMERAL_PUBLIC_KEY_BYTES) {
		throw new Boom('passkey: invalid primary ephemeral public key length', { statusCode: 400 })
	}

	if (!nonce || nonce.length !== NONCE_BYTES) {
		throw new Boom('passkey: invalid primary ephemeral nonce length', { statusCode: 400 })
	}

	return { publicKey, nonce }
}

export const deriveVerificationCode = (
	companionNonce: Uint8Array,
	primary: PasskeyPrimaryEphemeralIdentity
): string => {
	const digest = sha256(Buffer.concat([Buffer.from(companionNonce), Buffer.from(primary.publicKey)]))
	const code = Buffer.alloc(VERIFICATION_CODE_BYTES)
	for (let i = 0; i < VERIFICATION_CODE_BYTES; i++) {
		code[i] = primary.nonce[i]! ^ digest[i]!
	}

	return bytesToCrockford(code)
}

export const deriveEncryptionKey = ({
	companionPrivKey,
	primaryPublicKey,
	deviceType,
	ref
}: {
	companionPrivKey: Uint8Array
	primaryPublicKey: Uint8Array
	deviceType: proto.DeviceProps.PlatformType
	ref: string
}): Uint8Array => {
	const shared = Curve.sharedKey(companionPrivKey, primaryPublicKey)
	// the salt must match the deviceType declared in companion_hello, else the server derives a different key
	const salt = Buffer.from(`Companion Pairing ${String(deviceType)} with ref ${ref}`)
	return hkdf(shared, ENCRYPTION_KEY_BYTES, { salt, info: ENCRYPTION_KEY_INFO })
}

export const encryptPairingRequest = (encryptionKey: Uint8Array, plaintext: Uint8Array): Uint8Array => {
	const iv = randomBytes(GCM_IV_BYTES)
	// aesEncryptGCM suffixes the auth tag to the ciphertext (same layout as whatsmeow gcmutil.Encrypt); AAD empty
	const encryptedPayload = aesEncryptGCM(plaintext, encryptionKey, iv, Buffer.alloc(0))
	return proto.EncryptedPairingRequest.encode({ encryptedPayload, iv }).finish()
}

export const deriveHandoffKey = (advSecretKeyB64: string): Uint8Array => {
	return hkdf(Buffer.from(advSecretKeyB64, 'base64'), ENCRYPTION_KEY_BYTES, { info: HANDOFF_KEY_INFO })
}

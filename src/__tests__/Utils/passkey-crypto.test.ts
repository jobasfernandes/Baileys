import { Boom } from '@hapi/boom'
import { createHash, randomBytes } from 'crypto'
import { proto } from '../../../WAProto/index.js'
import { aesDecryptGCM, Curve, sha256 } from '../../Utils/crypto'
import {
	decodePrimaryEphemeralIdentity,
	deriveEncryptionKey,
	deriveVerificationCode,
	encryptPairingRequest,
	generateCompanionEphemeralIdentity
} from '../../Utils/passkey-crypto'

// independent Crockford base32 encoder (same alphabet as generics.bytesToCrockford / whatsmeow linkingBase32)
const CROCKFORD = '123456789ABCDEFGHJKLMNPQRSTVWXYZ'
const encodeCrockford = (buffer: Buffer): string => {
	let value = 0
	let bits = 0
	let out = ''
	for (const byte of buffer) {
		value = (value << 8) | byte
		bits += 8
		while (bits >= 5) {
			out += CROCKFORD[(value >>> (bits - 5)) & 31]
			bits -= 5
		}
	}

	if (bits > 0) {
		out += CROCKFORD[(value << (5 - bits)) & 31]
	}

	return out
}

describe('passkey-crypto', () => {
	describe('generateCompanionEphemeralIdentity', () => {
		const result = generateCompanionEphemeralIdentity({
			ref: 'test-ref',
			deviceType: proto.DeviceProps.PlatformType.CHROME
		})

		it('produces a commitment that is sha256(identity || nonce)', () => {
			const expected = sha256(
				Buffer.concat([Buffer.from(result.companionEphemeralIdentityBytes), result.companionNonce])
			)
			expect(Buffer.from(result.commitmentHash).equals(expected)).toBe(true)
			expect(result.companionNonce.length).toBe(32)
		})

		it('round-trips the ProloguePayload with matching identity, commitment and inner fields', () => {
			const prologue = proto.ProloguePayload.decode(result.prologuePayloadBytes)
			expect(
				Buffer.from(prologue.companionEphemeralIdentity!).equals(Buffer.from(result.companionEphemeralIdentityBytes))
			).toBe(true)
			expect(Buffer.from(prologue.commitment!.hash!).equals(Buffer.from(result.commitmentHash))).toBe(true)

			const inner = proto.CompanionEphemeralIdentity.decode(result.companionEphemeralIdentityBytes)
			expect(Buffer.from(inner.publicKey!).equals(Buffer.from(result.keyPair.public))).toBe(true)
			expect(inner.deviceType).toBe(proto.DeviceProps.PlatformType.CHROME)
			expect(inner.ref).toBe('test-ref')
		})
	})

	describe('deriveVerificationCode', () => {
		const companionNonce = randomBytes(32)
		const primaryPublicKey = randomBytes(32)
		const primaryNonce = randomBytes(32)
		const primary = { publicKey: primaryPublicKey, nonce: primaryNonce }

		it('is deterministic for the same inputs', () => {
			expect(deriveVerificationCode(companionNonce, primary)).toBe(deriveVerificationCode(companionNonce, primary))
		})

		it('matches an independent XOR + Crockford derivation and has no hyphen', () => {
			const digest = createHash('sha256')
				.update(Buffer.concat([companionNonce, primaryPublicKey]))
				.digest()
			const raw = Buffer.alloc(5)
			for (let i = 0; i < 5; i++) {
				raw[i] = primaryNonce[i]! ^ digest[i]!
			}

			const expected = encodeCrockford(raw)
			expect(deriveVerificationCode(companionNonce, primary)).toBe(expected)
			expect(expected.length).toBe(8)
			expect(expected).not.toContain('-')
		})
	})

	describe('deriveEncryptionKey', () => {
		it('is symmetric across the ECDH and yields a 32-byte key', () => {
			const companion = Curve.generateKeyPair()
			const primary = Curve.generateKeyPair()
			const ref = 'ref-123'
			const deviceType = proto.DeviceProps.PlatformType.CHROME

			const keyCompanionSide = deriveEncryptionKey({
				companionPrivKey: companion.private,
				primaryPublicKey: primary.public,
				deviceType,
				ref
			})
			const keyPrimarySide = deriveEncryptionKey({
				companionPrivKey: primary.private,
				primaryPublicKey: companion.public,
				deviceType,
				ref
			})

			expect(keyCompanionSide.length).toBe(32)
			expect(Buffer.from(keyCompanionSide).equals(Buffer.from(keyPrimarySide))).toBe(true)
		})
	})

	describe('encryptPairingRequest', () => {
		it('round-trips through aesDecryptGCM with a 12-byte iv', () => {
			const encryptionKey = randomBytes(32)
			const plaintext = proto.PairingRequest.encode({
				companionPublicKey: randomBytes(32),
				companionIdentityKey: randomBytes(32),
				advSecret: randomBytes(32)
			}).finish()

			const envelope = encryptPairingRequest(encryptionKey, plaintext)
			const decoded = proto.EncryptedPairingRequest.decode(envelope)

			expect(decoded.iv!.length).toBe(12)
			const recovered = aesDecryptGCM(decoded.encryptedPayload!, encryptionKey, decoded.iv!, Buffer.alloc(0))
			expect(Buffer.from(recovered).equals(Buffer.from(plaintext))).toBe(true)
		})
	})

	describe('decodePrimaryEphemeralIdentity', () => {
		it('accepts a valid identity (32-byte publicKey and nonce)', () => {
			const publicKey = randomBytes(32)
			const nonce = randomBytes(32)
			const bytes = proto.PrimaryEphemeralIdentity.encode({ publicKey, nonce }).finish()
			const decoded = decodePrimaryEphemeralIdentity(bytes)
			expect(Buffer.from(decoded.publicKey).equals(publicKey)).toBe(true)
			expect(Buffer.from(decoded.nonce).equals(nonce)).toBe(true)
		})

		it('rejects a wrong publicKey length', () => {
			const bytes = proto.PrimaryEphemeralIdentity.encode({
				publicKey: randomBytes(31),
				nonce: randomBytes(32)
			}).finish()
			expect(() => decodePrimaryEphemeralIdentity(bytes)).toThrow(Boom)
		})

		it('rejects a wrong nonce length', () => {
			const bytes = proto.PrimaryEphemeralIdentity.encode({
				publicKey: randomBytes(32),
				nonce: randomBytes(16)
			}).finish()
			expect(() => decodePrimaryEphemeralIdentity(bytes)).toThrow(Boom)
		})
	})
})

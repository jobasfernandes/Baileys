// bytefields are base64url unpadded strings (same convention as the browser / whatsmeow)
export type Base64URL = string

export interface AllowedCredential {
	id: Base64URL
	type: string
	transports?: string[]
}

// mirror of the server-sent PublicKeyCredentialRequestOptions
export interface WebAuthnPublicKey {
	challenge: Base64URL
	timeout?: number
	rpId: string
	allowCredentials: AllowedCredential[]
	userVerification?: string
	extensions?: Record<string, unknown>
}

// navigator.credentials.get(...).toJSON()
export interface WebAuthnResponseData {
	clientDataJSON: Base64URL
	authenticatorData: Base64URL
	signature: Base64URL
	userHandle?: Base64URL | null
}

export interface WebAuthnResponse {
	id: string
	rawId: Base64URL
	type: string
	response: WebAuthnResponseData
}

export interface PairPasskeyRequest {
	publicKey: WebAuthnPublicKey
}

export interface PairPasskeyConfirmation {
	code: string
	skipHandoffUX: boolean
}

export interface PairPasskeyError {
	error: Error
	continuation: boolean
}

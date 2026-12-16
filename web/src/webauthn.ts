import type { WebAuthnAssertion } from "./api";

export function toBase64url(buf: ArrayBuffer): string {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64url(s: string): ArrayBuffer {
    const padded = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
}

export function securityKeysSupported(): boolean {
    return typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;
}

type Descriptor = { type: string; id: string };

export async function createCredential(
    options: Record<string, unknown>,
): Promise<{ client_data_json: string; attestation_object: string }> {
    const user = options.user as { id: string; name: string; displayName: string };
    const publicKey: PublicKeyCredentialCreationOptions = {
        ...(options as unknown as PublicKeyCredentialCreationOptions),
        challenge: fromBase64url(options.challenge as string),
        user: { ...user, id: fromBase64url(user.id) },
        excludeCredentials: ((options.excludeCredentials as Descriptor[]) ?? []).map((c) => ({
            type: "public-key" as const,
            id: fromBase64url(c.id),
        })),
    };
    const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
    if (!cred) throw new Error("no credential");
    const res = cred.response as AuthenticatorAttestationResponse;
    return {
        client_data_json: toBase64url(res.clientDataJSON),
        attestation_object: toBase64url(res.attestationObject),
    };
}

export async function getAssertion(options: Record<string, unknown>): Promise<WebAuthnAssertion> {
    const publicKey: PublicKeyCredentialRequestOptions = {
        challenge: fromBase64url(options.challenge as string),
        rpId: options.rpId as string,
        timeout: options.timeout as number,
        userVerification: (options.userVerification as UserVerificationRequirement) ?? "discouraged",
        allowCredentials: ((options.allowCredentials as Descriptor[]) ?? []).map((c) => ({
            type: "public-key" as const,
            id: fromBase64url(c.id),
        })),
    };
    const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
    if (!cred) throw new Error("no credential");
    const res = cred.response as AuthenticatorAssertionResponse;
    return {
        credential_id: toBase64url(cred.rawId),
        client_data_json: toBase64url(res.clientDataJSON),
        authenticator_data: toBase64url(res.authenticatorData),
        signature: toBase64url(res.signature),
    };
}

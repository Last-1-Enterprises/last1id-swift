import Foundation
@preconcurrency import Security

/// ML-DSA-65 public key from a JWKS AKP member (RFC 9964 / RFC 9881).
///
/// `pub` is the 1952-byte FIPS 204 raw public key, base64url-encoded.
struct AKPPublicKey: Sendable {
    static let publicKeyBytes = 1952
    static let signatureBytes = 3309
    static let algorithm = "ML-DSA-65"

    var publicKey: Data
    var kid: String

    static func fromJWK(_ json: [String: Any]) -> AKPPublicKey? {
        guard Last1JSON.string(json["kty"]) == "AKP" else { return nil }
        if let use = Last1JSON.string(json["use"]), use != "sig" { return nil }
        if let alg = Last1JSON.string(json["alg"]), alg != algorithm { return nil }
        guard let kid = Last1JSON.string(json["kid"]), !kid.isEmpty, kid.count <= 256,
              let pubText = Last1JSON.string(json["pub"]),
              let publicKey = Base64URL.decode(pubText),
              publicKey.count == publicKeyBytes else {
            return nil
        }
        return AKPPublicKey(publicKey: publicKey, kid: kid)
    }
}

enum Last1IDJWKPublicKey: @unchecked Sendable {
    case rsa(SecKey)
    case mlDsa65(Data)
}

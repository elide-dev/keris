// CryptoKit owns every private key. Only Enclave-wrapped handles cross this pipe.
// Input: the operation, its flags, then six base64 lines (ec, pq, wrapping, encapsulated,
// message, context). Output: one "name base64" line per result.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum BackendError: String, Error { case unavailable, malformed, accessControl }

func field() throws -> Data {
    guard let line = readLine(), let data = Data(base64Encoded: line) else { throw BackendError.malformed }
    return data
}

// What a sudo token asks for, to show in the presence prompt.
func reason(_ message: Data) -> String {
    let pieces = message.split(separator: 46)
    guard pieces.count == 2 else { return "Authorize Keris signature" }
    var encoded = String(decoding: pieces[1], as: UTF8.self)
        .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while !encoded.count.isMultiple(of: 4) { encoded.append("=") }
    guard let data = Data(base64Encoded: encoded),
          let claims = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return "Authorize Keris signature" }
    let action = [claims["scope"], claims["resource"], claims["htm"], claims["htu"]]
        .compactMap { $0 as? String }.joined(separator: " ")
    return "Authorize Keris sudo request: " + action
}

@available(macOS 26.0, *)
func perform() throws -> [(String, Data)] {
    guard SecureEnclave.isAvailable else { throw BackendError.unavailable }
    guard let operation = readLine(), let flags = readLine() else { throw BackendError.malformed }
    let (ec, pq, wrapping) = (try field(), try field(), try field())
    let (encapsulated, message, context) = (try field(), try field(), try field())
    let authentication = LAContext()
    defer { authentication.invalidate() }
    switch operation {
    case "create":
        let access: SecAccessControlCreateFlags = flags.contains("p")
            ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       access, nil) else { throw BackendError.accessControl }
        var result: [(String, Data)] = []
        if flags.contains("e") {
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: acl)
            result += [("ec", key.dataRepresentation), ("point", key.publicKey.rawRepresentation)]
        }
        if flags.contains("q") {
            let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: acl)
            result += [("pq", key.dataRepresentation), ("public_pq", key.publicKey.rawRepresentation)]
        }
        if flags.contains("w") {
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl)
            result.append(("wrapping", key.dataRepresentation))
        }
        return result
    case "seal", "open":
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: wrapping)
        let info = Data("keris/enrollment-response/v1".utf8)
        if operation == "seal" {
            var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: .P256_SHA256_AES_GCM_256, info: info)
            return [("encapsulated", sender.encapsulatedKey), ("ciphertext", try sender.seal(message))]
        }
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: .P256_SHA256_AES_GCM_256,
                                           info: info, encapsulatedKey: encapsulated)
        return [("plaintext", try recipient.open(message))]
    case "sign":
        if flags.contains("s") { authentication.localizedReason = reason(message) }
        var result: [(String, Data)] = []
        if !ec.isEmpty {
            let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: ec,
                                                                authenticationContext: authentication)
            result.append(("ec", try key.signature(for: message).rawRepresentation))
        }
        if !pq.isEmpty {
            let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: pq,
                                                           authenticationContext: authentication)
            result.append(("pq", try key.signature(for: message, context: context)))
        }
        return result
    default:
        throw BackendError.malformed
    }
}

do {
    guard #available(macOS 26.0, *) else { throw BackendError.unavailable }
    let output = try perform().map { $0.0 + " " + $0.1.base64EncodedString() + "\n" }.joined()
    FileHandle.standardOutput.write(Data(output.utf8))
} catch {
    FileHandle.standardError.write(Data("Secure Enclave: \(error)\n".utf8))
    exit(1)
}

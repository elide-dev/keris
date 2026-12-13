// CryptoKit owns both private keys. Only Enclave-wrapped handles cross this pipe.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum BackendError: String, Error { case unavailable, malformed, accessControl }

struct Request: Decodable {
    let operation: String
    let role: String
    let ec: Data?
    let pq: Data?
    let wrapping: Data?
    let encapsulated: Data?
    let message: Data?
    let context: Data?
}

@available(macOS 26.0, *)
func perform(_ request: Request) throws -> [String: Data] {
    guard SecureEnclave.isAvailable else { throw BackendError.unavailable }
    let authentication = LAContext()
    defer { authentication.invalidate() }
    if request.operation == "create" {
        let flags: SecAccessControlCreateFlags = request.role == "sudo"
            ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       flags, nil) else { throw BackendError.accessControl }
        let ec = try SecureEnclave.P256.Signing.PrivateKey(accessControl: acl)
        var result = ["ec": ec.dataRepresentation, "point": ec.publicKey.rawRepresentation]
        if request.role == "device" {
            result["wrapping"] = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl).dataRepresentation
        }
        if request.role != "dpop" {
            let pq = try SecureEnclave.MLDSA87.PrivateKey(accessControl: acl)
            result["pq"] = pq.dataRepresentation
            result["public_pq"] = pq.publicKey.rawRepresentation
        }
        return result
    }
    if request.operation == "seal" || request.operation == "open" {
        guard let wrapping = request.wrapping, let message = request.message else { throw BackendError.malformed }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: wrapping)
        let info = Data("keris/enrollment-response/v1".utf8)
        if request.operation == "seal" {
            var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: .P256_SHA256_AES_GCM_256, info: info)
            return ["encapsulated": sender.encapsulatedKey, "ciphertext": try sender.seal(message)]
        }
        guard let encapsulated = request.encapsulated else { throw BackendError.malformed }
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: .P256_SHA256_AES_GCM_256,
                                           info: info, encapsulatedKey: encapsulated)
        return ["plaintext": try recipient.open(message)]
    }
    guard request.operation == "sign", let handle = request.ec, let message = request.message
        else { throw BackendError.malformed }
    if request.role == "sudo" {
        let pieces = message.split(separator: 46)
        guard pieces.count == 2 else { throw BackendError.malformed }
        var encoded = String(decoding: pieces[1], as: UTF8.self)
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while !encoded.count.isMultiple(of: 4) { encoded.append("=") }
        guard let data = Data(base64Encoded: encoded),
              let claims = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { throw BackendError.malformed }
        let action = [claims["scope"], claims["resource"], claims["htm"], claims["htu"]]
            .compactMap { $0 as? String }.joined(separator: " ")
        authentication.localizedReason = "Authorize Keris sudo request: " + action
    }
    let ec = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle, authenticationContext: authentication)
    var signature = try ec.signature(for: message).rawRepresentation
    if request.role != "dpop" {
        guard let handle = request.pq, let context = request.context else { throw BackendError.malformed }
        let pq = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: handle, authenticationContext: authentication)
        signature.append(try pq.signature(for: message, context: context))
    }
    return ["signature": signature]
}

do {
    guard #available(macOS 26.0, *) else { throw BackendError.unavailable }
    let request = try JSONDecoder().decode(Request.self, from: FileHandle.standardInput.readDataToEndOfFile())
    let result = try perform(request)
    FileHandle.standardOutput.write(try JSONEncoder().encode(result))
} catch {
    FileHandle.standardError.write(Data("Secure Enclave: \(error)\n".utf8))
    exit(1)
}

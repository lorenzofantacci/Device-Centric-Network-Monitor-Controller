import CryptoKit
import Foundation

public struct QEMUApplianceReceipt: Codable, Equatable {
    public let version: Int
    public let id: UUID
    public let release: String?
}

private struct QEMUApplianceTemplate: Decodable {
    struct Artifact: Decodable {
        let size: Int
        let sha256: String
    }
    let schema: Int
    let release: String
    let files: [String: Artifact]
}

private let applianceFiles = ["gateway.qcow2", "seed.iso", "vars.fd"]

private struct ProvisioningFailure: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

private func applianceFileSize(_ file: URL) throws -> Int {
    let properties = try file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
    guard properties.isRegularFile == true, properties.isSymbolicLink != true, let size = properties.fileSize else {
        throw ProvisioningFailure("Invalid appliance file \(file.lastPathComponent).")
    }
    return size
}

public func readQEMUApplianceReceipt(_ directory: URL) throws -> QEMUApplianceReceipt {
    let properties = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
    guard properties.isDirectory == true, properties.isSymbolicLink != true else {
        throw ProvisioningFailure("The appliance must be stored in its own directory.")
    }
    let manifest = directory.appendingPathComponent("appliance.json")
    guard try (1...4096).contains(applianceFileSize(manifest)) else {
        throw ProvisioningFailure("Invalid appliance receipt.")
    }
    let receipt = try JSONDecoder().decode(QEMUApplianceReceipt.self, from: Data(contentsOf: manifest))
    guard receipt.version == 1 else { throw ProvisioningFailure("Unsupported appliance format.") }
    for filename in applianceFiles {
        guard try applianceFileSize(directory.appendingPathComponent(filename)) > 0 else {
            throw ProvisioningFailure("Missing appliance data in \(filename).")
        }
    }
    return receipt
}

/// Build in the destination's parent so a single rename publishes only a finished disk.
public func installQEMUAppliance(from source: URL, at destination: URL,
                                 prepareDisk: @Sendable (URL) async throws -> Void) async throws {
    let manager = FileManager.default
    if manager.fileExists(atPath: destination.path) {
        _ = try readQEMUApplianceReceipt(destination)
        return
    }
    let manifest = source.appendingPathComponent("template.json")
    guard try (1...8192).contains(applianceFileSize(manifest)) else {
        throw ProvisioningFailure("Invalid appliance template manifest.")
    }
    let template = try JSONDecoder().decode(QEMUApplianceTemplate.self, from: Data(contentsOf: manifest))
    guard template.schema == 1, (1...80).contains(template.release.utf8.count),
          Set(template.files.keys) == Set(applianceFiles) else {
        throw ProvisioningFailure("Unsupported appliance template.")
    }
    let parent = destination.deletingLastPathComponent()
    try manager.createDirectory(at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let staging = parent.appendingPathComponent(".install-\(UUID().uuidString)")
    try manager.createDirectory(at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? manager.removeItem(at: staging) }
    for filename in applianceFiles {
        let original = source.appendingPathComponent(filename)
        let copy = staging.appendingPathComponent(filename)
        guard let artifact = template.files[filename], artifact.size > 0,
              try applianceFileSize(original) == artifact.size else {
            throw ProvisioningFailure("Incorrect size for bundled \(filename).")
        }
        try manager.copyItem(at: original, to: copy)
        try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: copy.path)
        let handle = try FileHandle(forReadingFrom: copy)
        defer { try? handle.close() }
        var digest = SHA256()
        while let block = try handle.read(upToCount: 1_048_576), !block.isEmpty {
            try Task.checkCancellation()
            digest.update(data: block)
        }
        let actual = digest.finalize().map { String(format: "%02x", $0) }.joined()
        guard actual == artifact.sha256 else {
            throw ProvisioningFailure("Checksum mismatch for bundled \(filename).")
        }
    }
    try await prepareDisk(staging.appendingPathComponent("gateway.qcow2"))
    let receipt = QEMUApplianceReceipt(version: 1, id: UUID(), release: template.release)
    let receiptURL = staging.appendingPathComponent("appliance.json")
    try JSONEncoder().encode(receipt).write(to: receiptURL, options: .atomic)
    try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: receiptURL.path)
    _ = try readQEMUApplianceReceipt(staging)
    try Task.checkCancellation()
    try manager.moveItem(at: staging, to: destination)
}

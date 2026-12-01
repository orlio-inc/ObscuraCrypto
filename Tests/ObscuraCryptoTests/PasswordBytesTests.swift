// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Orlio Inc.

import XCTest
@testable import ObscuraCrypto

/// Every function that takes a password also takes its UTF-8 bytes. The two
/// forms must derive the same keys, so a file locked with one opens with the
/// other; the bytes must come back as they were given, for the caller to
/// clear; and bytes already cleared must be refused, not used as zeros.
final class PasswordBytesTests: XCTestCase {

    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("PasswordBytesTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private static let password = "Grüße, mot de passe"

    private static func bytes(_ password: String) -> SecureBytes {
        SecureBytes(copying: Array(password.utf8))
    }

    private static func hex(_ key: SecureBytes) -> String {
        key.withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() }
    }

    // MARK: Key derivation

    /// RFC 7914, §11, as `PrimitivesTests` checks it for the text form.
    func testBytesMatchThePublishedVector() throws {
        let key = try KeyDerivation.pbkdf2SHA256(passwordBytes: Self.bytes("passwd"), salt: Data("salt".utf8), iterations: 1)
        XCTAssertEqual(Self.hex(key), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc")
    }

    func testBytesAndTextDeriveTheSameKey() throws {
        let salt = try KeyDerivation.makeSalt()
        for password in [Self.password, "a", ""] {
            let fromText = try KeyDerivation.pbkdf2SHA256(password: password, salt: salt, iterations: 1_000)
            let fromBytes = try KeyDerivation.pbkdf2SHA256(passwordBytes: Self.bytes(password), salt: salt, iterations: 1_000)
            XCTAssertEqual(fromText, fromBytes, "password of \(password.utf8.count) bytes")
        }
    }

    func testTheCallersBytesAreLeftAsGiven() throws {
        let password = Self.bytes(Self.password)
        _ = try KeyDerivation.pbkdf2SHA256(passwordBytes: password, salt: try KeyDerivation.makeSalt(), iterations: 1_000)
        XCTAssertFalse(password.isCleared)
        XCTAssertEqual(password.withUnsafeBytes { Array($0) }, Array(Self.password.utf8))
    }

    /// A cleared password is zeros, which would derive a key anyone can
    /// guess; it is refused instead.
    func testClearedBytesAreRefused() throws {
        let password = Self.bytes(Self.password)
        password.clear()
        XCTAssertThrowsError(try KeyDerivation.pbkdf2SHA256(passwordBytes: password, salt: try KeyDerivation.makeSalt(),
                                                            iterations: 1_000)) {
            XCTAssertEqual($0 as? ObscuraCryptoError, .keyCleared)
        }
        XCTAssertThrowsError(try VaultHeader.create(passwordBytes: password)) {
            XCTAssertEqual($0 as? ObscuraCryptoError, .keyCleared)
        }
    }

    // MARK: Vaults and folders

    func testAVaultLockedWithOneFormOpensWithTheOther() throws {
        let (fromBytes, key) = try VaultHeader.create(passwordBytes: Self.bytes(Self.password))
        XCTAssertEqual(try fromBytes.unlock(password: Self.password), key)

        let (fromText, otherKey) = try VaultHeader.create(password: Self.password)
        XCTAssertEqual(try fromText.unlock(passwordBytes: Self.bytes(Self.password)), otherKey)
        XCTAssertThrowsError(try fromText.unlock(passwordBytes: Self.bytes("not it"))) {
            XCTAssertEqual($0 as? ObscuraCryptoError, .wrongPassword)
        }
    }

    func testChangingAndSettingAPasswordFromBytes() throws {
        let (header, key) = try VaultHeader.create(password: Self.password)
        let changed = try header.changingPassword(from: Self.bytes(Self.password), to: Self.bytes("new password"))
        XCTAssertEqual(try changed.unlock(password: "new password"), key)
        XCTAssertThrowsError(try changed.unlock(password: Self.password))

        let set = try header.settingPassword(passwordBytes: Self.bytes("from the phrase"), masterKey: key)
        XCTAssertEqual(try set.unlock(password: "from the phrase"), key)
    }

    func testAFolderLockedWithOneFormOpensWithTheOther() throws {
        let (protection, folderKey) = try FolderProtection.create(passwordBytes: Self.bytes(Self.password))
        XCTAssertEqual(try protection.unlock(password: Self.password), folderKey)
        XCTAssertEqual(try protection.unlock(passwordBytes: Self.bytes(Self.password)), folderKey)
        XCTAssertThrowsError(try protection.unlock(passwordBytes: Self.bytes("not it"))) {
            XCTAssertEqual($0 as? ObscuraCryptoError, .wrongPassword)
        }
    }

    // MARK: Exports and shared items files

    func testAnExportWrittenWithBytesOpensWithText() throws {
        let (vault, masterKey) = try VaultHeader.create(password: Self.password)
        let manifest = Data(("{\"exportVersion\":1,\"vaultSalt\":\"\(vault.salt.base64EncodedString())\"," +
            "\"encryptedMEK\":\"\(vault.wrappedMasterKey.base64EncodedString())\",\"databaseSize\":3,\"mediaFiles\":[]}").utf8)
        let url = directory.appendingPathComponent("bytes.obscura")
        let writer = try ExportWriter(url: url, passwordBytes: Self.bytes(Self.password), manifest: manifest)
        try writer.write(Data([1, 2, 3]))
        try writer.finish()

        try ExportArchive.verify(url: url, password: Self.password)
        try ExportArchive.verify(url: url, passwordBytes: Self.bytes(Self.password))
        let archive = try ExportArchive(url: url, passwordBytes: Self.bytes(Self.password))
        XCTAssertEqual(try archive.index.unlockMasterKey(passwordBytes: Self.bytes(Self.password)), masterKey)
        XCTAssertThrowsError(try ExportArchive(url: url, passwordBytes: Self.bytes("not it"))) {
            XCTAssertEqual($0 as? ObscuraCryptoError, .wrongPassword)
        }
    }

    func testASharedItemsFileWrittenWithBytesOpensWithText() throws {
        let photo = directory.appendingPathComponent("photo")
        try Data(repeating: 7, count: 4_000).write(to: photo)
        let url = directory.appendingPathComponent("sent.obscurashared")
        try SharedItemsFile.write([.init(url: photo, kind: .photo, mimeType: "image/jpeg")],
                                  passwordBytes: Self.bytes(Self.password), to: url)

        XCTAssertNoThrow(try SharedItemsReader(url: url, password: Self.password))
        let reader = try SharedItemsReader(url: url, passwordBytes: Self.bytes(Self.password))
        var data = Data()
        try reader.read(reader.manifest.items[0].parts[0]) { data.append($0) }
        XCTAssertEqual(data, Data(repeating: 7, count: 4_000))
        XCTAssertThrowsError(try SharedItemsReader(url: url, passwordBytes: Self.bytes("not it"))) {
            XCTAssertEqual($0 as? ObscuraCryptoError, .wrongPassword)
        }
        XCTAssertThrowsError(try SharedItemsReader(url: url, passwordBytes: nil)) {
            XCTAssertEqual($0 as? ObscuraCryptoError, .wrongPassword)
        }
    }
}

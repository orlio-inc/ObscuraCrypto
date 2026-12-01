// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Orlio Inc.

package io.orlio.obscuracrypto

import io.orlio.obscuracrypto.SharedItemsFile.Kind
import io.orlio.obscuracrypto.SharedItemsFile.Source
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

/**
 * Every function that takes a password also takes its UTF-8 bytes. The two forms must derive the same keys, so a file locked with one
 * opens with the other, and the bytes must come back as they were given, for the caller to clear.
 */
class PasswordBytesTest : CryptoTestCase() {

    private val password = "Grüße, mot de passe"

    private fun bytes(password: String) = password.toByteArray(Charsets.UTF_8)

    @Test
    fun bytesAndTextDeriveTheSameKey() {
        val salt = KeyDerivation.makeSalt()
        for (password in listOf(password, "a", "")) {
            val fromText = KeyDerivation.pbkdf2SHA256(password, salt, 1_000)
            val fromBytes = KeyDerivation.pbkdf2SHA256(bytes(password), salt, 1_000)
            assertTrue(fromText.contentEquals(fromBytes), "password of ${bytes(password).size} bytes")
        }
    }

    @Test
    fun theCallersBytesAreLeftAsGiven() {
        val given = bytes(password)
        VaultHeader.create(given)
        assertContentEquals(bytes(password), given)
    }

    @Test
    fun aVaultLockedWithOneFormOpensWithTheOther() {
        val fromBytes = VaultHeader.create(bytes(password))
        assertTrue(fromBytes.header.unlock(password).contentEquals(fromBytes.masterKey))
        val fromText = VaultHeader.create(password)
        assertTrue(fromText.header.unlock(bytes(password)).contentEquals(fromText.masterKey))
        assertRefused<ObscuraCryptoException.WrongPassword> { fromText.header.unlock(bytes("not it")) }
    }

    @Test
    fun changingAndSettingAPasswordFromBytes() {
        val (header, key) = VaultHeader.create(password).let { it.header to it.masterKey }
        val changed = header.changingPassword(bytes(password), bytes("new password"))
        assertTrue(changed.unlock("new password").contentEquals(key))
        assertRefused<ObscuraCryptoException.WrongPassword> { changed.unlock(password) }
        val set = header.settingPassword(bytes("from the phrase"), key)
        assertTrue(set.unlock("from the phrase").contentEquals(key))
    }

    @Test
    fun aFolderLockedWithOneFormOpensWithTheOther() {
        val created = FolderProtection.create(bytes(password))
        assertTrue(created.protection.unlock(password).contentEquals(created.folderKey))
        assertTrue(created.protection.unlock(bytes(password)).contentEquals(created.folderKey))
        assertRefused<ObscuraCryptoException.WrongPassword> { created.protection.unlock(bytes("not it")) }
    }

    @Test
    fun anExportWrittenWithBytesOpensWithText() {
        val vault = VaultHeader.create(password)
        val encoder = Base64.getEncoder()
        val manifest = ("{\"exportVersion\":1,\"vaultSalt\":\"${encoder.encodeToString(vault.header.salt)}\"," +
            "\"encryptedMEK\":\"${encoder.encodeToString(vault.header.wrappedMasterKey)}\",\"databaseSize\":3,\"mediaFiles\":[]}")
            .toByteArray()
        val out = ByteArrayOutputStream()
        val writer = ExportWriter.begin(out, bytes(password))
        writer.writeManifest(manifest)
        writer.writeFile(ByteArrayInputStream(byteArrayOf(1, 2, 3)), 3)
        writer.finish()
        val file = file("bytes.obscura", out.toByteArray())

        ExportArchive.verify(file, password)
        ExportArchive.verify(file, bytes(password))
        ExportArchive.open(file, bytes(password)).use { archive ->
            assertTrue(archive.index.unlockMasterKey(bytes(password)).contentEquals(vault.masterKey))
        }
        assertRefused<ObscuraCryptoException.WrongPassword> { ExportArchive.open(file, bytes("not it")) }
    }

    @Test
    fun aSharedItemsFileWrittenWithBytesOpensWithText() {
        val photo = file("photo", ByteArray(4_000) { 7 })
        val out = File(directory, "sent.obscurashared")
        SharedItemsFile.write(listOf(Source(photo, Kind.PHOTO, mimeType = "image/jpeg")), bytes(password), out)

        SharedItemsReader.open(out, password).close()
        SharedItemsReader.open(out, bytes(password)).use { reader ->
            val read = ByteArrayOutputStream()
            reader.read(reader.manifest.items[0].parts[0]) { read.write(it) }
            assertContentEquals(ByteArray(4_000) { 7 }, read.toByteArray())
        }
        assertRefused<ObscuraCryptoException.WrongPassword> { SharedItemsReader.open(out, bytes("not it")) }
    }
}

//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2022 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOFoundationCompat
import XCTest

@testable import NIOSSH

// MARK: - Custom algorithms used by the tests

private let testKey = Data([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])

private enum CustomTestError: Error {
    case invalidCustomPublicKey, invalidCustomSignature, invalidMAC
}

/// A signature scheme that XORs the data with a short key. Entirely insecure, which is fine for a test.
private struct CustomSignature: NIOSSHSignatureProtocol {
    static let signaturePrefix = "custom-prefix"

    let rawRepresentation: Data

    func write(to buffer: inout ByteBuffer) -> Int {
        buffer.writeSSHString(self.rawRepresentation)
    }

    static func read(from buffer: inout ByteBuffer) throws -> CustomSignature {
        guard var buffer = buffer.readSSHString() else {
            throw CustomTestError.invalidCustomSignature
        }

        let data = buffer.readData(length: buffer.readableBytes)!
        return CustomSignature(rawRepresentation: data)
    }
}

private func xorWithTestKey<D: DataProtocol>(_ data: D) -> Data {
    var data = Data(data)
    for i in 0..<data.count {
        data[data.startIndex + i] ^= testKey[i % testKey.count]
    }
    return data
}

private struct CustomPublicKey: NIOSSHPublicKeyProtocol {
    static let publicKeyPrefix = "custom-prefix"

    static let readCount = NIOLockedValueBox(0)

    func isValidSignature<D: DataProtocol>(_ signature: NIOSSHSignatureProtocol, for data: D) -> Bool {
        xorWithTestKey(data) == signature.rawRepresentation
    }

    @discardableResult
    func write(to buffer: inout ByteBuffer) -> Int {
        0
    }

    var rawRepresentation: Data {
        testKey
    }

    static func read(from buffer: inout ByteBuffer) throws -> CustomPublicKey {
        guard buffer.readableBytes == 0 else {
            throw CustomTestError.invalidCustomPublicKey
        }

        Self.readCount.withLockedValue { $0 += 1 }
        return CustomPublicKey()
    }
}

private struct CustomPrivateKey: NIOSSHPrivateKeyProtocol {
    static let keyPrefix = "custom-prefix"

    var publicKey: NIOSSHPublicKeyProtocol {
        CustomPublicKey()
    }

    func signature<D: DataProtocol>(for data: D) throws -> NIOSSHSignatureProtocol {
        CustomSignature(rawRepresentation: xorWithTestKey(data))
    }
}

/// A key exchange whose shared secret is a constant.
private struct CustomKeyExchange: NIOSSHKeyExchangeAlgorithmProtocol {
    static var keyExchangeInitMessageId: UInt8 { 30 }
    static var keyExchangeReplyMessageId: UInt8 { 31 }
    static var keyExchangeAlgorithmNames: [Substring] { ["xorkex"] }

    static let completions = NIOLockedValueBox(0)

    private var previousSessionIdentifier: ByteBuffer?

    init(ourRole: SSHConnectionRole, previousSessionIdentifier: ByteBuffer?) {
        self.previousSessionIdentifier = previousSessionIdentifier
    }

    func initiateKeyExchangeClientSide(allocator: ByteBufferAllocator) -> ByteBuffer {
        allocator.buffer(string: "xorkex-hello")
    }

    private func finalize(
        initialExchangeBytes: ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) -> (exchangeHash: SHA512.Digest, result: KeyExchangeResult) {
        // The shared secret is "expanded", so that it is long enough for whatever transport protection is in use.
        let sharedSecret = Array(repeating: Array(testKey.reversed()), count: 16).flatMap { $0 }

        var hasher = SHA512()
        hasher.update(data: initialExchangeBytes.readableBytesView)
        hasher.update(data: sharedSecret)
        let exchangeHash = hasher.finalize()

        let sessionID = self.previousSessionIdentifier ?? ByteBuffer(bytes: Array(exchangeHash))
        let keys = NIOSSHSessionKeys(
            initialInboundIV: Array(sharedSecret[0..<expectedKeySizes.ivSize]),
            initialOutboundIV: Array(sharedSecret[0..<expectedKeySizes.ivSize]),
            inboundEncryptionKey: SymmetricKey(data: Data(sharedSecret[0..<expectedKeySizes.encryptionKeySize])),
            outboundEncryptionKey: SymmetricKey(data: Data(sharedSecret[0..<expectedKeySizes.encryptionKeySize])),
            inboundMACKey: SymmetricKey(data: Data(sharedSecret[0..<expectedKeySizes.macKeySize])),
            outboundMACKey: SymmetricKey(data: Data(sharedSecret[0..<expectedKeySizes.macKeySize]))
        )
        return (exchangeHash, KeyExchangeResult(sessionID: sessionID, keys: keys))
    }

    mutating func completeKeyExchangeServerSide(
        clientKeyExchangeMessage message: ByteBuffer,
        serverHostKey: NIOSSHPrivateKey,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> (KeyExchangeResult, NIOSSHKeyExchangeServerReply) {
        guard message == allocator.buffer(string: "xorkex-hello") else {
            throw NIOSSHError.invalidExchangeHashSignature
        }

        let (exchangeHash, result) = self.finalize(
            initialExchangeBytes: initialExchangeBytes,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )
        let reply = NIOSSHKeyExchangeServerReply(
            hostKey: serverHostKey.publicKey,
            publicKey: allocator.buffer(string: "xorkex-reply"),
            signature: try serverHostKey.sign(digest: exchangeHash)
        )
        Self.completions.withLockedValue { $0 += 1 }
        return (result, reply)
    }

    mutating func receiveServerKeyExchangePayload(
        serverKeyExchangeMessage: NIOSSHKeyExchangeServerReply,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> KeyExchangeResult {
        let (exchangeHash, result) = self.finalize(
            initialExchangeBytes: initialExchangeBytes,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )

        guard
            serverKeyExchangeMessage.hostKey.isValidSignature(serverKeyExchangeMessage.signature, for: exchangeHash)
        else {
            throw NIOSSHError.invalidExchangeHashSignature
        }

        Self.completions.withLockedValue { $0 += 1 }
        return result
    }
}

/// A transport protection that takes its own framing and offers two MACs, written the way an implementation outside
/// of NIOSSH has to: it implements only the MAC-aware requirements.
private class XORTransportProtection: NIOSSHTransportProtection {
    class var macNames: [String] { ["insecure-sha1-a", "insecure-sha1-b"] }

    static let cipherName = "xor-with-42"
    static var cipherBlockSize: Int { 18 }

    static func keySizes(forMac mac: String?) throws -> ExpectedKeySizes {
        guard let mac, Self.macNames.contains(mac) else {
            throw CustomTestError.invalidMAC
        }
        return .init(ivSize: 19, encryptionKeySize: 17, macKeySize: 15)
    }

    /// The MAC that every instance of any subclass was constructed with, in order, tagged with the type.
    static let constructed = NIOLockedValueBox<[String]>([])
    static let packetsDecrypted = NIOLockedValueBox(0)

    private let mac: String

    required init(initialKeys: NIOSSHSessionKeys, mac: String?) throws {
        guard let mac, Self.macNames.contains(mac) else {
            throw CustomTestError.invalidMAC
        }
        self.mac = mac
        XORTransportProtection.constructed.withLockedValue { $0.append("\(type(of: self)):\(mac)") }
    }

    var macBytes: Int { 20 }

    func updateKeys(_ newKeys: NIOSSHSessionKeys) throws {}

    func decryptFirstBlock(_: inout ByteBuffer) throws {
        // The length is not encrypted.
    }

    private func macFor(_ plaintext: Data) -> Insecure.SHA1.Digest {
        // The two MACs are different functions, so a mismatch is noticed.
        Insecure.SHA1.hash(data: Data([self.mac.hasSuffix("a") ? 0xA : 0xB]) + plaintext)
    }

    func decryptAndVerifyRemainingPacket(_ source: inout ByteBuffer, sequenceNumber: UInt32) throws -> ByteBuffer {
        guard
            let length: UInt32 = source.readInteger(),
            var ciphertext = source.readData(length: Int(length)),
            let mac = source.readData(length: 20),
            ciphertext.count > 0, ciphertext.count % Self.cipherBlockSize == 0
        else {
            throw NIOSSHError.invalidEncryptedPacketLength
        }

        for i in 0..<ciphertext.count {
            ciphertext[ciphertext.startIndex + i] ^= 42
        }
        var plaintext = ciphertext

        guard Data(self.macFor(plaintext)) == mac else {
            throw CustomTestError.invalidMAC
        }

        let paddingBytes = plaintext[plaintext.startIndex]
        guard paddingBytes >= 4, Int(paddingBytes) < plaintext.count else {
            throw NIOSSHError.invalidDecryptedPlaintextLength
        }

        plaintext.removeFirst()
        plaintext.removeLast(Int(paddingBytes))
        Self.packetsDecrypted.withLockedValue { $0 += 1 }
        return ByteBuffer(data: plaintext)
    }

    func encryptPacket(
        _ packet: NIOSSHEncryptablePayload,
        to outboundBuffer: inout ByteBuffer,
        sequenceNumber: UInt32
    ) throws {
        let packetLengthIndex = outboundBuffer.writerIndex
        let packetPaddingIndex = outboundBuffer.writerIndex + MemoryLayout<UInt32>.size

        outboundBuffer.moveWriterIndex(forwardBy: MemoryLayout<UInt32>.size + MemoryLayout<UInt8>.size)
        let payloadBytes = outboundBuffer.writeEncryptablePayload(packet)

        // The length is not encrypted, so only the padding length byte and the payload count towards the block size.
        var encryptedBufferSize = payloadBytes + MemoryLayout<UInt8>.size
        var paddingBytes = Self.cipherBlockSize - (encryptedBufferSize % Self.cipherBlockSize)
        if paddingBytes < 4 {
            paddingBytes += Self.cipherBlockSize
        }
        encryptedBufferSize += outboundBuffer.writeSSHPaddingBytes(count: paddingBytes)

        outboundBuffer.setInteger(UInt32(encryptedBufferSize), at: packetLengthIndex)
        outboundBuffer.setInteger(UInt8(paddingBytes), at: packetPaddingIndex)

        var plaintext = outboundBuffer.getBytes(at: packetPaddingIndex, length: encryptedBufferSize)!
        let mac = self.macFor(Data(plaintext))
        for i in 0..<plaintext.count {
            plaintext[i] ^= 42
        }

        outboundBuffer.setBytes(plaintext, at: packetPaddingIndex)
        outboundBuffer.writeBytes(mac)
    }
}

/// The server's flavour of the protection only supports the second MAC, so that must be the one that is negotiated.
private final class SecondMACOnlyXORTransportProtection: XORTransportProtection {
    override class var macNames: [String] { ["insecure-sha1-b"] }
}

// MARK: - Tests

final class CustomAlgorithmTests: XCTestCase {
    private var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        NIOSSHAlgorithms.unregisterAlgorithms()
        CustomPublicKey.readCount.withLockedValue { $0 = 0 }
        CustomKeyExchange.completions.withLockedValue { $0 = 0 }
        XORTransportProtection.constructed.withLockedValue { $0 = [] }
        XORTransportProtection.packetsDecrypted.withLockedValue { $0 = 0 }
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        // The registry is process-wide: leave it as other tests expect to find it.
        NIOSSHAlgorithms.unregisterAlgorithms()
        self.channel = nil
    }

    private func runHandshakeAndOpenChannel(_ harness: TestHarness) throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Opening a channel proves that encrypted traffic flows in both directions after the handshake.
        _ = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    func testCustomPublicKeyForUserAuthentication() throws {
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)

        let clientAuthKey = NIOSSHPrivateKey(custom: CustomPrivateKey())

        var harness = TestHarness()
        harness.clientAuthDelegate = PrivateKeyClientAuth(clientAuthKey)
        harness.serverAuthDelegate = ExpectPublicKeyAuth(clientAuthKey.publicKey)

        try self.runHandshakeAndOpenChannel(harness)
        XCTAssertGreaterThan(CustomPublicKey.readCount.withLockedValue { $0 }, 0)
    }

    func testCustomHostKey() throws {
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)

        let clientAuthKey = NIOSSHPrivateKey(ed25519Key: .init())

        var harness = TestHarness()
        harness.serverHostKeys = [NIOSSHPrivateKey(custom: CustomPrivateKey())]
        harness.clientAuthDelegate = PrivateKeyClientAuth(clientAuthKey)
        harness.serverAuthDelegate = ExpectPublicKeyAuth(clientAuthKey.publicKey)

        try self.runHandshakeAndOpenChannel(harness)
        XCTAssertGreaterThan(CustomPublicKey.readCount.withLockedValue { $0 }, 0)
    }

    func testCustomHostKeyIsRefusedWhenNotRegistered() throws {
        // Without the registration the client does not offer the algorithm, so there is nothing to negotiate.
        var harness = TestHarness()
        harness.serverHostKeys = [NIOSSHPrivateKey(custom: CustomPrivateKey())]

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertThrowsError(try self.channel.interactInMemory()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .keyExchangeNegotiationFailure)
        }
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)
    }

    func testCustomKeyExchange() throws {
        NIOSSHAlgorithms.register(keyExchangeAlgorithm: CustomKeyExchange.self)

        // The custom algorithm is ahead of the built-in ones, so it is the one that is negotiated.
        var harness = TestHarness()
        harness.clientKeyExchangeAlgorithms =
            [CustomKeyExchange.self] + SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations
        harness.serverKeyExchangeAlgorithms =
            [CustomKeyExchange.self] + SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations

        try self.runHandshakeAndOpenChannel(harness)
        XCTAssertEqual(CustomKeyExchange.completions.withLockedValue { $0 }, 2)
    }

    func testBuiltInKeyExchangeStillPreferredWhenCustomIsAppended() throws {
        var harness = TestHarness()
        harness.clientKeyExchangeAlgorithms =
            SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations + [CustomKeyExchange.self]
        harness.serverKeyExchangeAlgorithms =
            SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations + [CustomKeyExchange.self]

        try self.runHandshakeAndOpenChannel(harness)
        XCTAssertEqual(CustomKeyExchange.completions.withLockedValue { $0 }, 0)
    }

    func testCustomKeyExchangeCanBeTheOnlyOneInCommon() throws {
        // A server that only knows the custom algorithm, and a client that has it last.
        var harness = TestHarness()
        harness.clientKeyExchangeAlgorithms =
            SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations + [CustomKeyExchange.self]
        harness.serverKeyExchangeAlgorithms = [CustomKeyExchange.self]

        try self.runHandshakeAndOpenChannel(harness)
        XCTAssertEqual(CustomKeyExchange.completions.withLockedValue { $0 }, 2)
    }

    func testCustomTransportProtectionNegotiatesAmongItsMACs() throws {
        var harness = TestHarness()
        harness.clientTransportProtectionSchemes = [XORTransportProtection.self]
        harness.serverTransportProtectionSchemes = [SecondMACOnlyXORTransportProtection.self]

        try self.runHandshakeAndOpenChannel(harness)

        // The client would rather have the first MAC, but the server only does the second: both sides must build
        // their protection with the one they agreed on, and not with the first one in the list.
        let constructed = XORTransportProtection.constructed.withLockedValue { $0 }
        XCTAssertEqual(
            Set(constructed),
            ["XORTransportProtection:insecure-sha1-b", "SecondMACOnlyXORTransportProtection:insecure-sha1-b"]
        )
        XCTAssertGreaterThan(XORTransportProtection.packetsDecrypted.withLockedValue { $0 }, 0)
    }

    func testCustomTransportProtectionPrefersTheFirstSharedMAC() throws {
        var harness = TestHarness()
        harness.clientTransportProtectionSchemes = [XORTransportProtection.self]
        harness.serverTransportProtectionSchemes = [XORTransportProtection.self]

        try self.runHandshakeAndOpenChannel(harness)

        let constructed = XORTransportProtection.constructed.withLockedValue { $0 }
        XCTAssertFalse(constructed.isEmpty)
        XCTAssertTrue(constructed.allSatisfy { $0 == "XORTransportProtection:insecure-sha1-a" }, "\(constructed)")
    }

    func testCustomTransportProtectionSurvivesRekeying() throws {
        var harness = TestHarness()
        harness.clientTransportProtectionSchemes = [XORTransportProtection.self]
        harness.serverTransportProtectionSchemes = [XORTransportProtection.self]

        try self.runHandshakeAndOpenChannel(harness)
        let before = XORTransportProtection.packetsDecrypted.withLockedValue { $0 }

        XCTAssertNoThrow(try self.channel.clientSSHHandler!._rekey())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(self.channel.activeServerChannels.count, 2)
        XCTAssertGreaterThan(XORTransportProtection.packetsDecrypted.withLockedValue { $0 }, before)
    }

    func testAllCustomAlgorithmsTogether() throws {
        NIOSSHAlgorithms.register(keyExchangeAlgorithm: CustomKeyExchange.self)
        NIOSSHAlgorithms.register(transportProtectionScheme: XORTransportProtection.self)
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)

        let clientAuthKey = NIOSSHPrivateKey(custom: CustomPrivateKey())

        var harness = TestHarness()
        harness.clientKeyExchangeAlgorithms = [CustomKeyExchange.self]
        harness.serverKeyExchangeAlgorithms = [CustomKeyExchange.self]
        harness.clientTransportProtectionSchemes = [XORTransportProtection.self]
        harness.serverTransportProtectionSchemes = [SecondMACOnlyXORTransportProtection.self]
        harness.serverHostKeys = [NIOSSHPrivateKey(custom: CustomPrivateKey())]
        harness.clientAuthDelegate = PrivateKeyClientAuth(clientAuthKey)
        harness.serverAuthDelegate = ExpectPublicKeyAuth(clientAuthKey.publicKey)

        try self.runHandshakeAndOpenChannel(harness)

        XCTAssertEqual(CustomKeyExchange.completions.withLockedValue { $0 }, 2)
        XCTAssertGreaterThan(CustomPublicKey.readCount.withLockedValue { $0 }, 0)
        XCTAssertEqual(
            Set(XORTransportProtection.constructed.withLockedValue { $0 }),
            ["XORTransportProtection:insecure-sha1-b", "SecondMACOnlyXORTransportProtection:insecure-sha1-b"]
        )
        XCTAssertGreaterThan(XORTransportProtection.packetsDecrypted.withLockedValue { $0 }, 0)
        XCTAssertEqual(self.channel.serverSSHHandler?.username, "foo")
    }

    func testCustomHostKeyAlgorithmsAreOfferedAfterTheBuiltInOnes() throws {
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)

        let allocator = ByteBufferAllocator()
        let client = SSHKeyExchangeStateMachine(
            allocator: allocator,
            loop: EmbeddedEventLoop(),
            role: .client(
                .init(userAuthDelegate: ExplodingAuthDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            ),
            remoteVersion: Constants.version,
            protectionSchemes: [AES256GCMOpenSSHTransportProtection.self],
            previousSessionIdentifier: nil
        )

        let message = client.createKeyExchangeMessage()
        XCTAssertEqual(
            message.serverHostKeyAlgorithms,
            ["ssh-ed25519", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp521", "custom-prefix"]
        )
        XCTAssertEqual(
            message.keyExchangeAlgorithms,
            SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations.flatMap { $0.keyExchangeAlgorithmNames }
        )
    }

    func testCustomKeyExchangeNamesAreOfferedAfterTheBuiltInOnes() throws {
        let allocator = ByteBufferAllocator()
        var configuration = SSHClientConfiguration(
            userAuthDelegate: ExplodingAuthDelegate(),
            serverAuthDelegate: AcceptAllHostKeysDelegate()
        )
        configuration.keyExchangeAlgorithms.append(CustomKeyExchange.self)

        let client = SSHKeyExchangeStateMachine(
            allocator: allocator,
            loop: EmbeddedEventLoop(),
            role: .client(configuration),
            remoteVersion: Constants.version,
            protectionSchemes: [AES256GCMOpenSSHTransportProtection.self],
            previousSessionIdentifier: nil
        )

        let message = client.createKeyExchangeMessage()
        XCTAssertEqual(message.keyExchangeAlgorithms.last, "xorkex")
        XCTAssertEqual(
            message.keyExchangeAlgorithms.first,
            SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations.first?.keyExchangeAlgorithmNames.first
        )
    }

    // MARK: Keys and signatures

    func testCustomKeysRoundTripThroughTheWireFormat() throws {
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)

        let privateKey = NIOSSHPrivateKey(custom: CustomPrivateKey())
        var buffer = ByteBuffer()
        buffer.writeSSHHostKey(privateKey.publicKey)

        let parsed = try XCTUnwrap(buffer.readSSHHostKey())
        XCTAssertEqual(parsed, privateKey.publicKey)
        XCTAssertEqual(parsed.hashValue, privateKey.publicKey.hashValue)
        XCTAssertEqual(String(parsed.keyPrefix), "custom-prefix")
        XCTAssertEqual(buffer.readableBytes, 0)

        let signature = try privateKey.sign(digest: SHA256.hash(data: [1, 2, 3]))
        var signatureBuffer = ByteBuffer()
        signatureBuffer.writeSSHSignature(signature)
        let parsedSignature = try XCTUnwrap(signatureBuffer.readSSHSignature())
        XCTAssertEqual(parsedSignature, signature)
        XCTAssertTrue(parsed.isValidSignature(parsedSignature, for: SHA256.hash(data: [1, 2, 3])))
        XCTAssertFalse(parsed.isValidSignature(parsedSignature, for: SHA256.hash(data: [1, 2, 4])))
    }

    func testUnregisteredCustomKeysAreNotParsed() throws {
        // Only a key that has been registered can be read: anything else is an unknown algorithm.
        var buffer = ByteBuffer()
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)
        buffer.writeSSHHostKey(NIOSSHPrivateKey(custom: CustomPrivateKey()).publicKey)
        NIOSSHAlgorithms.unregisterAlgorithms()

        XCTAssertThrowsError(try buffer.readSSHHostKey()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .unknownPublicKey)
        }
        XCTAssertEqual(buffer.readerIndex, 0)
    }

    func testCustomAndBuiltInSignaturesNeverValidateEachOther() throws {
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)

        let customKey = NIOSSHPrivateKey(custom: CustomPrivateKey())
        let ed25519Key = NIOSSHPrivateKey(ed25519Key: .init())
        let digest = SHA256.hash(data: [1, 2, 3])

        let customSignature = try customKey.sign(digest: digest)
        let ed25519Signature = try ed25519Key.sign(digest: digest)

        XCTAssertTrue(customKey.publicKey.isValidSignature(customSignature, for: digest))
        XCTAssertTrue(ed25519Key.publicKey.isValidSignature(ed25519Signature, for: digest))
        XCTAssertFalse(customKey.publicKey.isValidSignature(ed25519Signature, for: digest))
        XCTAssertFalse(ed25519Key.publicKey.isValidSignature(customSignature, for: digest))
        XCTAssertNotEqual(customKey.publicKey, ed25519Key.publicKey)
        XCTAssertNotEqual(customSignature, ed25519Signature)
    }

    func testCustomKeysCannotBeCertified() throws {
        let customKey = NIOSSHPrivateKey(custom: CustomPrivateKey()).publicKey
        let caKey = NIOSSHPrivateKey(ed25519Key: .init())

        let signature = try caKey.sign(digest: SHA256.hash(data: [1, 2, 3]))
        XCTAssertThrowsError(
            try NIOSSHCertifiedPublicKey(
                nonce: ByteBuffer(bytes: [1, 2, 3]),
                serial: 1,
                type: .user,
                key: customKey,
                keyID: "id",
                validPrincipals: ["foo"],
                validAfter: 0,
                validBefore: .max,
                criticalOptions: [:],
                extensions: [:],
                signatureKey: caKey.publicKey,
                signature: signature
            )
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidCertificate)
        }
    }

    func testRegistrationIsIdempotentAndCannotShadowBuiltInAlgorithms() throws {
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)
        NIOSSHAlgorithms.register(publicKey: CustomPublicKey.self, signature: CustomSignature.self)
        XCTAssertEqual(NIOSSHPublicKey.customPublicKeyAlgorithms.count, 1)
        XCTAssertEqual(NIOSSHPublicKey.customSignatures.count, 1)

        struct ShadowingPublicKey: NIOSSHPublicKeyProtocol {
            static let publicKeyPrefix = "ssh-ed25519"
            var rawRepresentation: Data { Data() }
            func isValidSignature<D: DataProtocol>(_ signature: NIOSSHSignatureProtocol, for data: D) -> Bool { true }
            func write(to buffer: inout ByteBuffer) -> Int { 0 }
            static func read(from buffer: inout ByteBuffer) throws -> ShadowingPublicKey { ShadowingPublicKey() }
        }

        NIOSSHAlgorithms.register(publicKey: ShadowingPublicKey.self, signature: CustomSignature.self)
        XCTAssertEqual(NIOSSHPublicKey.customPublicKeyAlgorithms.count, 1)
        XCTAssertFalse(SSHKeyExchangeStateMachine.supportedServerHostKeyAlgorithms.filter { $0 == "ssh-ed25519" }.count > 1)
    }

    // MARK: Authenticated username

    func testServerReportsTheAuthenticatedUsername() throws {
        // The default harness authenticates the user "foo" with a password after one denial.
        let harness = TestHarness()
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNil(self.channel.serverSSHHandler?.username)

        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.serverSSHHandler?.username, "foo")
        XCTAssertNil(self.channel.clientSSHHandler?.username)
    }

    func testServerDoesNotReportAUsernameThatWasRefused() throws {
        var harness = TestHarness()
        harness.serverAuthDelegate = DenyAllServerAuthDelegate()
        harness.clientAuthDelegate = InfinitePasswordDelegate()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        // The client keeps retrying until the server gives up, so this is expected to fail.
        _ = try? self.channel.interactInMemory()
        XCTAssertNil(self.channel.serverSSHHandler?.username)
    }
}

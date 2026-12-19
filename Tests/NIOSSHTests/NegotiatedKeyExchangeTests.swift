//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

/// Tests for key exchange negotiation seen from `NIOSSHHandler`, which is how an application learns which
/// algorithm protects its connection.
final class NegotiatedKeyExchangeTests: XCTestCase {
    private var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
    }

    /// Whether this platform has the post-quantum hybrid built in.
    private var hasMLKEM: Bool {
        SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations.contains {
            $0.keyExchangeAlgorithmNames.contains("mlkem768x25519-sha256")
        }
    }

    private func connect(_ harness: TestHarness = TestHarness()) throws {
        try self.channel.configureWithHarness(harness)
        try self.channel.activate()
        try self.channel.interactInMemory()
    }

    func testNothingIsNegotiatedBeforeKeyExchange() throws {
        try self.channel.configureWithHarness(TestHarness())
        XCTAssertNil(self.channel.clientSSHHandler?.negotiatedKeyExchangeAlgorithm)
        XCTAssertNil(self.channel.serverSSHHandler?.negotiatedKeyExchangeAlgorithm)
    }

    func testBuiltInsPutThePostQuantumHybridFirst() throws {
        let names = SSHKeyExchangeStateMachine.bundledKeyExchangeImplementations.flatMap {
            $0.keyExchangeAlgorithmNames
        }
        if self.hasMLKEM {
            XCTAssertEqual(names.first, "mlkem768x25519-sha256")
        }
        // The classical methods are still offered, for peers that do not have the hybrid.
        XCTAssertTrue(names.contains("curve25519-sha256"))
    }

    func testDefaultsNegotiateTheHybridWhereTheOSHasIt() throws {
        try self.connect()

        let expected = self.hasMLKEM ? "mlkem768x25519-sha256" : "ecdh-sha2-nistp384"
        XCTAssertEqual(self.channel.clientSSHHandler?.negotiatedKeyExchangeAlgorithm, expected)
        XCTAssertEqual(self.channel.serverSSHHandler?.negotiatedKeyExchangeAlgorithm, expected)
    }

    func testAPeerWithoutTheHybridFallsBackToCurve25519() throws {
        var harness = TestHarness()
        harness.serverKeyExchangeAlgorithms = [EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>.self]
        try self.connect(harness)

        XCTAssertEqual(self.channel.clientSSHHandler?.negotiatedKeyExchangeAlgorithm, "curve25519-sha256")
        XCTAssertEqual(self.channel.serverSSHHandler?.negotiatedKeyExchangeAlgorithm, "curve25519-sha256")
    }

    func testAClientWithoutTheHybridStillConnectsToAServerThatHasIt() throws {
        var harness = TestHarness()
        harness.clientKeyExchangeAlgorithms = [EllipticCurveKeyExchange<P256.KeyAgreement.PrivateKey>.self]
        try self.connect(harness)

        XCTAssertEqual(self.channel.clientSSHHandler?.negotiatedKeyExchangeAlgorithm, "ecdh-sha2-nistp256")
        XCTAssertEqual(self.channel.serverSSHHandler?.negotiatedKeyExchangeAlgorithm, "ecdh-sha2-nistp256")
    }

    func testTheNegotiatedAlgorithmSurvivesRekeying() throws {
        try self.connect()
        let before = self.channel.clientSSHHandler?.negotiatedKeyExchangeAlgorithm
        XCTAssertNotNil(before)

        try self.channel.clientSSHHandler!._rekey()
        try self.channel.interactInMemory()
        XCTAssertEqual(self.channel.clientSSHHandler?.negotiatedKeyExchangeAlgorithm, before)

        try self.channel.serverSSHHandler!._rekey()
        try self.channel.interactInMemory()
        XCTAssertEqual(self.channel.serverSSHHandler?.negotiatedKeyExchangeAlgorithm, before)

        // The connection still works after both rekeys.
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        try self.channel.interactInMemory()
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }
}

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

import NIOConcurrencyHelpers

/// The process-wide registry of algorithms implemented outside of NIOSSH.
///
/// Public key and signature implementations must be registered here before NIOSSH can parse them off the wire,
/// as the wire only carries their names. Registration is idempotent.
///
/// Key exchange algorithms and transport protection schemes are selected through
/// ``SSHClientConfiguration/keyExchangeAlgorithms`` and ``SSHClientConfiguration/transportProtectionSchemes``
/// (and the server equivalents); registering them here as well is accepted so that one code path can set up all
/// three kinds, but it does not change what a connection offers.
public enum NIOSSHAlgorithms {
    /// Records a custom key exchange algorithm.
    public static func register(keyExchangeAlgorithm type: NIOSSHKeyExchangeAlgorithmProtocol.Type) {
        CustomAlgorithms.registry.withLockedValue { registry in
            if !registry.keyExchangeAlgorithms.contains(where: { $0 == type }) {
                registry.keyExchangeAlgorithms.append(type)
            }
        }
    }

    /// Records a custom transport protection scheme.
    public static func register(transportProtectionScheme type: NIOSSHTransportProtection.Type) {
        CustomAlgorithms.registry.withLockedValue { registry in
            if !registry.transportProtectionSchemes.contains(where: { $0 == type }) {
                registry.transportProtectionSchemes.append(type)
            }
        }
    }

    /// Registers a custom public key and signature pair, so that they can be used for host keys and for public key authentication.
    ///
    /// A pair whose public key name is already taken by a built-in algorithm or by an earlier registration is ignored.
    public static func register<
        PublicKey: NIOSSHPublicKeyProtocol,
        Signature: NIOSSHSignatureProtocol
    >(
        publicKey type: PublicKey.Type,
        signature: Signature.Type
    ) {
        let prefix = type.publicKeyPrefix
        guard !NIOSSHPublicKey.isBundledAlgorithm(prefix) else {
            return
        }

        CustomAlgorithms.registry.withLockedValue { registry in
            if !registry.publicKeyAlgorithms.contains(where: { $0.publicKeyPrefix == prefix }) {
                registry.publicKeyAlgorithms.append(type)
                registry.signatures.append(signature)
            }
        }
    }

    /// Removes everything that has been registered. Used by unit tests, as the registry is shared by the whole process.
    internal static func unregisterAlgorithms() {
        CustomAlgorithms.registry.withLockedValue { $0 = CustomAlgorithms.Registered() }
    }
}

internal enum CustomAlgorithms {
    // Metatypes are immutable, and the registry is only ever accessed under its lock.
    struct Registered: @unchecked Sendable {
        var transportProtectionSchemes: [NIOSSHTransportProtection.Type] = []
        var keyExchangeAlgorithms: [NIOSSHKeyExchangeAlgorithmProtocol.Type] = []
        var publicKeyAlgorithms: [NIOSSHPublicKeyProtocol.Type] = []
        var signatures: [NIOSSHSignatureProtocol.Type] = []
    }

    static let registry = NIOLockedValueBox(Registered())
}

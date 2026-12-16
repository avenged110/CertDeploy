// MARK: - DER.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// A tiny DER (ASN.1) writer and reader — just enough to build and inspect X.509 certificates.
nonisolated enum DER {
    // MARK: Writing

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        [tag] + length(content.count) + content
    }

    static func length(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var bytes: [UInt8] = []
        var v = n
        while v > 0 { bytes.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    static func sequence(_ parts: [[UInt8]]) -> [UInt8] { tlv(0x30, parts.flatMap { $0 }) }
    static func set(_ parts: [[UInt8]]) -> [UInt8] { tlv(0x31, parts.flatMap { $0 }) }
    static func null() -> [UInt8] { [0x05, 0x00] }
    static func boolean(_ b: Bool) -> [UInt8] { [0x01, 0x01, b ? 0xFF : 0x00] }
    static func octetString(_ b: [UInt8]) -> [UInt8] { tlv(0x04, b) }
    static func bitString(_ b: [UInt8], unusedBits: UInt8 = 0) -> [UInt8] { tlv(0x03, [unusedBits] + b) }
    static func utf8String(_ s: String) -> [UInt8] { tlv(0x0C, Array(s.utf8)) }
    static func ia5String(_ s: String) -> [UInt8] { tlv(0x16, Array(s.utf8)) }
    static func explicit(_ n: UInt8, _ content: [UInt8]) -> [UInt8] { tlv(0xA0 | n, content) }
    static func implicitPrimitive(_ n: UInt8, _ content: [UInt8]) -> [UInt8] { tlv(0x80 | n, content) }

    /// A positive INTEGER from big-endian magnitude bytes.
    static func integer(_ magnitude: [UInt8]) -> [UInt8] {
        var m = Array(magnitude.drop(while: { $0 == 0 }))
        if m.isEmpty { m = [0] }
        if m[0] & 0x80 != 0 { m.insert(0, at: 0) }
        return tlv(0x02, m)
    }

    static func integer(_ value: Int) -> [UInt8] {
        var bytes: [UInt8] = []
        var v = value
        repeat { bytes.insert(UInt8(v & 0xFF), at: 0); v >>= 8 } while v > 0
        return integer(bytes)
    }

    static func oid(_ dotted: String) -> [UInt8] {
        let parts = dotted.split(separator: ".").compactMap { UInt64($0) }
        precondition(parts.count >= 2, "Bad OID \(dotted)")
        var body: [UInt8] = [UInt8(parts[0] * 40 + parts[1])]
        for var p in parts.dropFirst(2) {
            var chunk: [UInt8] = [UInt8(p & 0x7F)]
            p >>= 7
            while p > 0 { chunk.insert(UInt8(p & 0x7F) | 0x80, at: 0); p >>= 7 }
            body += chunk
        }
        return tlv(0x06, body)
    }

    /// A UTC Gregorian calendar, made once (dates are formatted and parsed by hand, no DateFormatter).
    static let utc: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "UTC")!
        return c
    }()

    /// UTCTime before 2050, GeneralizedTime from 2050 on (RFC 5280 §4.1.2.5).
    static func time(_ date: Date) -> [UInt8] {
        let c = utc.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        // A Gregorian calendar always fills in every component asked for.
        let year = c.year ?? 1970
        let rest = [c.month, c.day, c.hour, c.minute, c.second].map { digits($0 ?? 0, 2) }.joined()
        if year < 2050 {
            return tlv(0x17, Array((digits(year % 100, 2) + rest + "Z").utf8))
        }
        return tlv(0x18, Array((digits(year, 4) + rest + "Z").utf8))
    }

    /// `n` in decimal, zero-padded to `width` digits.
    static func digits(_ n: Int, _ width: Int) -> String {
        let s = String(n)
        return String(repeating: "0", count: max(0, width - s.count)) + s
    }

    // MARK: Reading

    struct Node: Sendable {
        let tag: UInt8
        /// The full encoding, header included.
        let raw: [UInt8]
        /// The content bytes only.
        let content: [UInt8]

        func children() throws -> [Node] {
            var out: [Node] = []
            var i = 0
            while i < content.count {
                let (node, used) = try DER.parse(content, at: i)
                out.append(node)
                i += used
            }
            return out
        }

        var oidString: String? {
            guard tag == 0x06, !content.isEmpty else { return nil }
            var parts: [UInt64] = [UInt64(content[0] / 40), UInt64(content[0] % 40)]
            var v: UInt64 = 0
            for b in content.dropFirst() {
                v = (v << 7) | UInt64(b & 0x7F)
                if b & 0x80 == 0 { parts.append(v); v = 0 }
            }
            return parts.map(String.init).joined(separator: ".")
        }

        var stringValue: String? {
            switch tag {
            case 0x0C, 0x13, 0x16, 0x14, 0x1A: return String(decoding: content, as: UTF8.self)
            case 0x1E: // BMPString
                var scalars: [UInt16] = []
                stride(from: 0, to: content.count - 1, by: 2).forEach { scalars.append(UInt16(content[$0]) << 8 | UInt16(content[$0 + 1])) }
                return String(decoding: scalars, as: UTF16.self)
            default: return nil
            }
        }
    }

    enum ParseError: LocalizedError {
        case truncated
        var errorDescription: String? { "That certificate or key is damaged or incomplete." }
        var recoverySuggestion: String? { "Export it from pfSense again and use the new file." }
    }

    static func parse(_ bytes: [UInt8], at start: Int = 0) throws -> (Node, Int) {
        guard start + 2 <= bytes.count else { throw ParseError.truncated }
        let tag = bytes[start]
        var i = start + 1
        var len = Int(bytes[i]); i += 1
        if len & 0x80 != 0 {
            let n = len & 0x7F
            guard n > 0, n <= 4, i + n <= bytes.count else { throw ParseError.truncated }
            len = 0
            for _ in 0..<n { len = (len << 8) | Int(bytes[i]); i += 1 }
        }
        guard i + len <= bytes.count else { throw ParseError.truncated }
        let node = Node(tag: tag, raw: Array(bytes[start..<(i + len)]), content: Array(bytes[i..<(i + len)]))
        return (node, i + len - start)
    }

    static func parse(_ data: Data) throws -> Node { try parse([UInt8](data)).0 }

    /// Exact RFC 5280 parsing: UTCTime YY of 50–99 means 19YY, 00–49 means 20YY.
    static func parseTime(_ node: Node) -> Date? {
        let digits = node.content.dropLast()   // trailing "Z"
        guard node.content.last == UInt8(ascii: "Z"), digits.allSatisfy({ (0x30...0x39).contains($0) }) else { return nil }
        let d = digits.map { Int($0 - 0x30) }
        func num(_ i: Int, _ n: Int) -> Int { d[i..<(i + n)].reduce(0) { $0 * 10 + $1 } }
        var comps = DateComponents()
        var i: Int
        switch (node.tag, d.count) {
        case (0x17, 12): let yy = num(0, 2); comps.year = yy >= 50 ? 1900 + yy : 2000 + yy; i = 2
        case (0x18, 14): comps.year = num(0, 4); i = 4
        default: return nil
        }
        comps.month = num(i, 2); comps.day = num(i + 2, 2)
        comps.hour = num(i + 4, 2); comps.minute = num(i + 6, 2); comps.second = num(i + 8, 2)
        return utc.date(from: comps)
    }
}

/// Bytes as hexadecimal text, two digits each.
nonisolated enum Hex {
    private static let upper = Array("0123456789ABCDEF"), lower = Array("0123456789abcdef")

    static func string(_ bytes: some Sequence<UInt8>, uppercase: Bool = true, separator: String = "") -> String {
        let table = uppercase ? upper : lower
        return bytes.map { String([table[Int($0 >> 4)], table[Int($0 & 0x0F)]]) }.joined(separator: separator)
    }
}

nonisolated enum OID {
    static let rsaEncryption = "1.2.840.113549.1.1.1"
    static let sha256WithRSA = "1.2.840.113549.1.1.11"
    static let sha384WithRSA = "1.2.840.113549.1.1.12"
    static let sha512WithRSA = "1.2.840.113549.1.1.13"
    static let sha1WithRSA = "1.2.840.113549.1.1.5"
    static let ecPublicKey = "1.2.840.10045.2.1"
    static let prime256v1 = "1.2.840.10045.3.1.7"
    static let secp384r1 = "1.3.132.0.34"
    static let secp521r1 = "1.3.132.0.35"
    static let ecdsaSHA256 = "1.2.840.10045.4.3.2"
    static let ecdsaSHA384 = "1.2.840.10045.4.3.3"
    static let ecdsaSHA512 = "1.2.840.10045.4.3.4"
    static let commonName = "2.5.4.3"
    static let organization = "2.5.4.10"
    static let organizationalUnit = "2.5.4.11"
    static let email = "1.2.840.113549.1.9.1"
    static let basicConstraints = "2.5.29.19"
    static let keyUsage = "2.5.29.15"
    static let extKeyUsage = "2.5.29.37"
    static let subjectKeyId = "2.5.29.14"
    static let authorityKeyId = "2.5.29.35"
    static let subjectAltName = "2.5.29.17"
    static let serverAuth = "1.3.6.1.5.5.7.3.1"
    static let clientAuth = "1.3.6.1.5.5.7.3.2"
    static let codeSigning = "1.3.6.1.5.5.7.3.3"
}

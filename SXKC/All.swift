//
//  顺心控车 Lite · iOS 全部源码（单文件版）
//
//  为什么合并：GitHub 网页上传时，二十几个文件分散在多个目录里，
//  要重复多次「进目录 → Upload files → 选文件 → 提交」，容易漏、
//  也容易传错目录；一旦漏传，编译出的包会出现「版本号是新的、
//  功能还是旧的」这种最难查的情况。
//
//  合并后，整个工程的源码只在这个文件里，上传一次就覆盖全部。
//  2.01 起小组件已删除，整个工程只有这一个 target。
//
//  各段顺序与原文件名一一对应，段落之间用分隔线标出。
//

import Foundation
import CommonCrypto
import Security
import CoreLocation
import UIKit
import UserNotifications
import CoreBluetooth
import Combine
import SwiftUI
import MapKit


// ==========================================================================
//  SXKC/Core/Hex.swift  ——  基础：十六进制
// ==========================================================================

/// 十六进制与字节数组互转。与 Android 版 Hex.java 行为逐字节一致：
/// 输入含非法字符时返回空数组，长度为奇数时左补 0。
enum Hex {

    private static let upper: [Character] = Array("0123456789ABCDEF")

    static func of(_ b: [UInt8]) -> String {
        var out = ""
        out.reserveCapacity(b.count * 2)
        for v in b {
            out.append(upper[Int(v >> 4)])
            out.append(upper[Int(v & 0x0F)])
        }
        return out
    }

    static func of(_ d: Data) -> String {
        return of([UInt8](d))
    }

    static func to(_ s: String) -> [UInt8] {
        var t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return [] }
        if t.count % 2 != 0 { t = "0" + t }
        var out = [UInt8]()
        out.reserveCapacity(t.count / 2)
        var idx = t.startIndex
        while idx < t.endIndex {
            let next = t.index(idx, offsetBy: 2)
            guard let byte = UInt8(t[idx..<next], radix: 16) else { return [] }
            out.append(byte)
            idx = next
        }
        return out
    }

    static func data(_ s: String) -> Data {
        return Data(to(s))
    }
}


// ==========================================================================
//  SXKC/Core/Crypto.swift  ——  基础：加解密
// ==========================================================================

/// AES-128-ECB / SHA1 / HMAC-SHA1。
///
/// 与 Android 版 Crypto.java 对齐：ECB、无填充、单块 16 字节。
/// HMAC 这里手写（而不是直接调 CCHmac），是为了在空密钥时行为与 Java 端完全一致，
/// 避免 CCHmac 对 NULL 指针的处理差异导致签名对不上、服务端报错。
enum Crypto {

    enum CryptoError: Error, LocalizedError {
        case aesFailed(Int32)
        case badKeySize

        var errorDescription: String? {
            switch self {
            case .aesFailed(let s): return "AES 运算失败 (CCCrypt status=\(s))"
            case .badKeySize: return "密钥不是 16 字节"
            }
        }
    }

    // MARK: - AES-128-ECB / NoPadding

    static func aesEncrypt(_ key: [UInt8], _ data: [UInt8]) throws -> [UInt8] {
        return try crypt(op: CCOperation(kCCEncrypt), key: key, data: data)
    }

    static func aesDecrypt(_ key: [UInt8], _ data: [UInt8]) throws -> [UInt8] {
        return try crypt(op: CCOperation(kCCDecrypt), key: key, data: data)
    }

    private static func crypt(op: CCOperation, key: [UInt8], data: [UInt8]) throws -> [UInt8] {
        let blockSize = 16
        guard key.count == 16 else { throw CryptoError.badKeySize }
        guard !data.isEmpty, data.count % blockSize == 0 else {
            throw CryptoError.aesFailed(-1)
        }
        var out = [UInt8](repeating: 0, count: data.count + blockSize)
        // 容量必须先取出来：下面 withUnsafeMutableBytes 的闭包持有 out 的独占写权限，
        // 在闭包里再读 out.count 会触发 "overlapping accesses to 'out'" 编译错误。
        let outCap = out.count
        var outLen = 0
        let status: CCCryptorStatus = key.withUnsafeBytes { keyPtr -> CCCryptorStatus in
            data.withUnsafeBytes { dataPtr -> CCCryptorStatus in
                out.withUnsafeMutableBytes { outPtr -> CCCryptorStatus in
                    CCCrypt(op,
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionECBMode),
                            keyPtr.baseAddress, key.count, nil,
                            dataPtr.baseAddress, data.count,
                            outPtr.baseAddress, outCap,
                            &outLen)
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.aesFailed(status) }
        return Array(out[0..<outLen])
    }

    // MARK: - SHA1

    static func sha1(_ bytes: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        if bytes.isEmpty {
            CC_SHA1(nil, 0, &digest)
        } else {
            bytes.withUnsafeBytes { p in
                _ = CC_SHA1(p.baseAddress, CC_LONG(bytes.count), &digest)
            }
        }
        return digest
    }

    static func sha1Upper(_ text: String) -> String {
        return Hex.of(sha1(Array(text.utf8)))
    }

    /// 协议签名：HMAC-SHA1 后转大写 HEX，密钥为空串（与 Java 端手写实现等价）
    static func hmacSha1Upper(_ key: String, _ text: String) -> String {
        var k = [UInt8](repeating: 0, count: 64)
        let raw = Array(key.utf8)
        let n = min(raw.count, 64)
        for i in 0..<n { k[i] = raw[i] }

        var ipad = [UInt8](repeating: 0, count: 64)
        var opad = [UInt8](repeating: 0, count: 64)
        for i in 0..<64 {
            ipad[i] = 0x36 ^ k[i]
            opad[i] = 0x5C ^ k[i]
        }
        let inner = sha1(ipad + Array(text.utf8))
        return Hex.of(sha1(opad + inner))
    }

    // MARK: - 1.84：菱菱邦（52Car 渠道）用的 AES-128-CBC / SHA-256

    /// AES-128-CBC + PKCS7（IV 全 0）。
    ///
    /// 只用来解 52Car 的 `sd` 包裹响应：Base64 → 本函数解密 → 再 Base64 → JSON。
    /// 实测这组请求头下服务端直接回明文 JSON，走不到这里；留着是防某天被切回加密。
    static func aesCbcDecrypt(key: [UInt8], iv: [UInt8], data: [UInt8]) throws -> [UInt8] {
        guard key.count == 16, iv.count == 16 else { throw CryptoError.badKeySize }
        guard !data.isEmpty else { return [] }
        var out = [UInt8](repeating: 0, count: data.count + 16)
        let outCap = out.count
        var outLen = 0
        let status: CCCryptorStatus = key.withUnsafeBytes { kp -> CCCryptorStatus in
            iv.withUnsafeBytes { ip -> CCCryptorStatus in
                data.withUnsafeBytes { dp -> CCCryptorStatus in
                    out.withUnsafeMutableBytes { op -> CCCryptorStatus in
                        CCCrypt(CCOperation(kCCDecrypt),
                                CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(kCCOptionPKCS7Padding),
                                kp.baseAddress, key.count,
                                ip.baseAddress,
                                dp.baseAddress, data.count,
                                op.baseAddress, outCap,
                                &outLen)
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.aesFailed(status) }
        return Array(out[0..<outLen])
    }

    /// SHA-256 → 小写 HEX（菱菱邦车控签名：path + token + nonce + 毫秒时间戳 + appVersion）
    static func sha256Hex(_ text: String) -> String {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        let bytes = Array(text.utf8)
        if bytes.isEmpty {
            CC_SHA256(nil, 0, &digest)
        } else {
            bytes.withUnsafeBytes { p in
                _ = CC_SHA256(p.baseAddress, CC_LONG(bytes.count), &digest)
            }
        }
        return Hex.of(digest).lowercased()
    }
}


// ==========================================================================
//  SXKC/Core/Frame.swift  ——  组帧与解析（门位就在这里）
// ==========================================================================

/// 蓝牙帧构造。已用实车抓包逐字节验证：
/// ```
/// 明文 19B : FF 12 <11|12> type seq payload(14B)
/// 线上 20B : FF 12 <11|12> + AES128-ECB(key, 明文[3..19]) + CRC8
/// CRC8     : sum(明文 19 字节) & 0xFF
/// key      : 握手=btkey，业务=btrand
/// btrand   : btrandkey + "FFFF"；btrandkey 由毫秒时间戳派生
/// ```
enum Frame {

    static let TYPE_CTRL = 0x12
    static let TYPE_HANDSHAKE = 0x31
    static let TYPE_STATUS = 0x69

    static func crc(_ plain: [UInt8]) -> UInt8 {
        var s = 0
        for b in plain { s += Int(b) }
        return UInt8(s & 0xFF)
    }

    static func build(type: Int,
                      seq: Int,
                      payload: [UInt8],
                      key: [UInt8],
                      handshake: Bool) throws -> [UInt8] {

        var body = [UInt8](repeating: 0, count: 16)
        body[0] = UInt8(type & 0xFF)
        body[1] = UInt8(seq & 0xFF)
        let n = min(payload.count, 14)
        if n > 0 {
            for i in 0..<n { body[2 + i] = payload[i] }
        }

        var plain = [UInt8](repeating: 0, count: 19)
        plain[0] = 0xFF
        plain[1] = 0x12
        plain[2] = handshake ? 0x11 : 0x12
        for i in 0..<16 { plain[3 + i] = body[i] }

        let cipher = try Crypto.aesEncrypt(key, body)

        var out = [UInt8](repeating: 0, count: 20)
        out[0] = plain[0]
        out[1] = plain[1]
        out[2] = plain[2]
        for i in 0..<16 { out[3 + i] = cipher[i] }
        out[19] = crc(plain)
        return out
    }

    /// 解密线上帧的 16 字节主体；**帧头或 CRC 不对就返回 nil**。
    ///
    /// 这一步必须校验：AES/ECB/NoPadding 解密任何 16 字节都会"成功"，
    /// 若只靠返回值判断，用错密钥时拿到的是 16 字节随机数，永远不会走到兜底分支。
    static func open(_ frame: [UInt8], _ key: [UInt8]) -> [UInt8]? {
        guard frame.count >= 20, key.count == 16 else { return nil }
        guard frame[0] == 0xFF, frame[1] == 0x12 else { return nil }

        let body = Array(frame[3..<19])
        guard let plain = try? Crypto.aesDecrypt(key, body), plain.count == 16 else { return nil }

        var full = [UInt8](repeating: 0, count: 19)
        full[0] = 0xFF
        full[1] = 0x12
        full[2] = frame[2]
        for i in 0..<16 { full[3 + i] = plain[i] }

        guard frame[19] == crc(full) else { return nil }
        return plain
    }

    /// btrandkey：28 位，由毫秒时间戳派生（原样照抄 BleG801.cmdValid）
    static func btrandKey(_ tMs: Int64) -> String {
        var s = String(tMs)
            + String(tMs / 123456)
            + String(tMs / 1234567)
            + String(tMs / 12345678)
        if s.count >= 28 {
            return String(s.prefix(28))
        }
        while s.count < 28 { s += "0" }
        return s
    }

    /// 状态帧 body[5] 的 0x20 位表示已设防（已锁）
    static func armedOfStatusBody(_ body: [UInt8]) -> Bool {
        return body.count > 5 && (body[5] & 0x20) != 0
    }

    /// 状态帧 body[5] 的原始字节，日志里直接打出来方便对比
    static func statusFlags(_ body: [UInt8]) -> String {
        guard body.count > 5 else { return "--" }
        return String(format: "%02X", body[5])
    }

    /// 是否有车门开着。
    ///
    /// 门位在 `body[3]` 的低 4 位，来自原版 `UtilsField.parseVstStatus`：
    /// `dor_lf=0x08 / dor_lb=0x02 / dor_rf=0x04 / dor_rb=0x01`。
    ///
    /// **但这台车机不区分具体是哪扇门**：实测开任意一扇门，原版 App 的车模上
    /// 四个门全部显示"已打开"，帧里就是 `0x0F`；四门全关时是 `0x00`。
    /// 所以这里只做布尔判断，不去解析单独某扇门 —— 解析了也是假的。
    static func anyDoorOpen(_ body: [UInt8]) -> Bool {
        return body.count > 3 && (body[3] & 0x0F) != 0
    }

    // 1.22 起不再解析尾箱（body[3] bit4）：那个掩码是从原版二进制里抄来的，
    // 但三份实车日志里从没出现过它单独置位。留着它的风险是——万一这个位另有含义，
    // 就会永久拦住锁车（车整夜不锁），比漏判尾箱严重得多。
}


// ==========================================================================
//  SXKC/Core/Geo.swift  ——  地理计算
// ==========================================================================

/// 按「手机与车的实际距离」决定开锁 / 锁车。
///
/// 与 `Logic.decide`（蓝牙 RSSI 判据）二选一，由 `AutoEngine` 按 `Geo.usable` 的结果挑选。
/// 与 Android 的 `Logic.decideGeo` 一一对应，三处刻意的不对称全部保留，原因都写在下面对应位置。
enum Geo {

    static let NONE = Logic.NONE
    static let UNLOCK = Logic.UNLOCK
    static let LOCK = Logic.LOCK

    // MARK: 门限

    struct Cfg {
        /// 总开关。关掉就永远回落到蓝牙判据
        var enabled = true
        var autoUnlock = true
        var autoLock = true

        /// 靠近门限（米）：点估计落在它之内算「在车旁」
        var inM: Double = 10
        /// 离开门限（米）：必须明显超过它才算「走了」。
        /// 与 inM 之间这段是**死区**，专门吃掉 GPS 在门限线上来回飘导致的
        /// 开锁→锁车→开锁连发。
        var outM: Double = 30

        /// 判「近」能容忍的最大定位误差（米）。误差比门限本身还大时，判近没有意义
        var accNearM: Double = 30
        /// 判「远」放宽一些，否则在地库里永远不敢锁车
        var accFarM: Double = 80

        /// 手机定位多久算新鲜。超过它就不用这份数据——人可能已经走远，系统还没更新
        var phoneFreshMs: Int64 = 120_000
        /// 车机位置最旧能接受多久。停车后本来就不再上报，所以给得很宽
        var carLocMaxAgeMs: Int64 = 30 * 24 * 3600 * 1000

        /// 连续多少拍方向一致才动作
        var confirmTicks = 2
        /// 判「近」要连续保持多久（毫秒）才算数。
        /// 原来用「两拍」，可拍数在 iOS 上是跟着系统定位回调走的（可能 1 秒也可能几分钟），
        /// 换成时间之后语义才稳定。
        var confirmHoldMs: Int64 = 15_000
        var unlockCooldownMs: Int64 = 60_000
        var lockCooldownMs: Int64 = 60_000
        /// 离开多久之后重置「本次到访已开过锁」，下次走近才能再开
        var awayMs: Int64 = 30_000

        /// 行使否决权所需的信号余量（dB）：RSSI 至少强于「靠近门限」这么多，才允许否决判远。
        ///
        /// 蓝牙能穿墙。这台车贴车时在 -70 上下，隔一层楼板衰减 10~15dB 变成 -82~-85。
        /// 若只判「连着就否决」，人在二楼、车在楼下 25 米，就既不开锁也不锁车——
        /// 车整夜停着没锁，而卡片显示「距车 25 米 · 判据：定位」，一切看着正常。
        var vetoSlackDb = 6

        /// 否决最长有效时长。超过之后 GPS 说远就照锁，不再听蓝牙的。
        ///
        /// 5 分钟是权衡：真贴着车走动的人不会在外面站 5 分钟还被判远；
        /// 而「人在楼里、车在楼下」这种，最多晚 5 分钟锁上，不会整夜不锁。
        var vetoMaxMs: Int64 = 5 * 60 * 1000
    }

    // MARK: 输入状态

    struct St {
        // 车机位置
        var carValid = false
        var carLat = 0.0
        var carLng = 0.0
        /// 车机最后一次上报定位的时刻；停车后不再更新，用来看这个位置有多旧
        var carLocAt: Int64 = 0

        // 手机位置
        var phoneValid = false
        var phoneLat = 0.0
        var phoneLng = 0.0
        /// 水平精度半径（米）
        var phoneAcc = 9999.0
        var phoneFixAt: Int64 = 0

        var now: Int64 = 0
        var armedKnown = false
        var armed = false
        var moving = false
        var busy = false

        /// 算出来的直线距离（米）。NaN 表示算不出来
        var dist = Double.nan

        /// 蓝牙佐证：连着、有新鲜帧、信号够强 —— 人确实贴着车
        var bleNear = false
        /// 蓝牙否决：连着、有新鲜帧、信号没弱太多 → 无论 GPS 说什么都不该判「离开」
        ///
        /// 两条限权见 `Cfg.vetoSlackDb` / `Cfg.vetoMaxMs`。少了任何一条，
        /// 人在楼上、蓝牙穿墙还连着，就永远不会判「离开」—— 车整夜不锁。
        var bleVeto = false
        /// 本轮否决从什么时候开始；0 表示当前没有在否决
        var vetoSince: Int64 = 0

        var visited = false
        var unlockedThisVisit = false
        var lastUnlockAt: Int64 = 0
        var lastLockAt: Int64 = 0
        /// 连续判定在近处 / 远处的次数，由 decide 就地累加
        var nearTicks = 0
        var farTicks = 0
        /// 本次「离开」从什么时候开始算；0 表示没在离开
        var farSince: Int64 = 0
        /// 最近一次判定在近处的时刻
        var lastNearAt: Int64 = 0
        /// 这一轮「判近」从什么时候开始连续成立；0 = 当前没在近处。
        /// 用它算「持续了多久」，替代原来按拍数确认的做法。
        var nearSince: Int64 = 0
    }

    // MARK: 几何

    private static let earthR = 6_371_000.0

    /// 坐标是否可信。`(0,0)` 必须挡掉：没定位成功时平台常回 0，
    /// 拿它去算距离会得出「车在几内亚湾」，后果是站在车边被判成几千公里外。
    static func valid(_ lat: Double, _ lng: Double) -> Bool {
        if !lat.isFinite || !lng.isFinite { return false }
        if lat == 0 && lng == 0 { return false }
        if abs(lat) > 90 || abs(lng) > 180 { return false }
        return true
    }

    /// Haversine 直线距离（米）
    static func distance(_ lat1: Double, _ lng1: Double,
                         _ lat2: Double, _ lng2: Double) -> Double {
        if !valid(lat1, lng1) || !valid(lat2, lng2) { return Double.nan }
        let rad = Double.pi / 180
        let p1 = lat1 * rad
        let p2 = lat2 * rad
        let dp = (lat2 - lat1) * rad
        let dl = (lng2 - lng1) * rad
        let a = sin(dp / 2) * sin(dp / 2) + cos(p1) * cos(p2) * sin(dl / 2) * sin(dl / 2)
        let c = 2 * atan2(sqrt(a), sqrt(max(0, 1 - a)))
        return earthR * c
    }

    /// 这套判据此刻能不能用。
    ///
    /// 四个条件缺一个就必须老实回落到蓝牙——而不是「拿个大概的数字凑合判一下」。
    /// 因为两个方向的误判都很难受：30 米外把车解开（东西可能被顺走），
    /// 或者站在车边被锁上（还得掏手机）。
    static func usable(_ s: St, _ c: Cfg) -> Bool {
        if !c.enabled { return false }
        if !s.carValid || !s.phoneValid { return false }
        if s.dist.isNaN { return false }
        if s.phoneAcc > max(c.accNearM, c.accFarM) { return false }
        if s.now - s.phoneFixAt > c.phoneFreshMs { return false }
        if s.carLocAt > 0 && s.now - s.carLocAt > c.carLocMaxAgeMs { return false }
        return true
    }

    // MARK: 决策

    /// 纯函数式决策；会就地更新 nearTicks / farTicks / farSince / visited / unlockedThisVisit。
    static func decide(_ s: inout St, _ c: Cfg) -> Int {
        if !usable(s, c) {
            s.nearTicks = 0
            s.farTicks = 0
            return NONE
        }

        let near = s.bleNear || (s.dist <= c.inM && s.phoneAcc <= c.accNearM)
        let far = !s.bleNear && !s.bleVeto && s.dist >= c.outM && s.phoneAcc <= c.accFarM

        if near {
            s.nearTicks += 1
            if s.nearSince == 0 { s.nearSince = s.now }
            s.farTicks = 0
            s.farSince = 0
            s.visited = true
            s.lastNearAt = s.now
        } else if far {
            s.farTicks += 1
            s.nearTicks = 0
            s.nearSince = 0
            if s.farSince == 0 { s.farSince = s.now }
        } else {
            // 死区 / 数据勉强：计数清零，谁也别想靠累积蒙过去
            s.nearTicks = 0
            s.nearSince = 0
            s.farTicks = 0
            s.farSince = 0
        }

        // 这次到访算不算结束：看「离开最近一次判近」过了多久，而不是「连续判远」多久。
        // 旧写法要求 farSince 连续累积，而 10~30 米是死区，人在那个区间时 farSince
        // 每拍清零 → 「离开」永远不成立 → unlockedThisVisit 永不重置 →
        // 下次真的走到车边也不开锁，而且全程没有任何报错。
        // 死区只该吃掉抖动，不该把「人已经走了」这个事实一起吃掉。
        if s.lastNearAt > 0 {
            let held = s.now - s.lastNearAt
            let need = s.farTicks > 0 ? c.awayMs : c.awayMs * 2
            if held > need { s.unlockedThisVisit = false }
        }

        if s.busy || !s.armedKnown { return NONE }

        // ① 在车旁且车锁着 → 开锁。判近要「持续」而不是「N 拍」；
        //    蓝牙同时证明「贴着了」就免确认——那条信号比 GPS 精确得多。
        let nearHeld = s.nearSince > 0 && (s.now - s.nearSince) >= c.confirmHoldMs
        if c.autoUnlock && s.armed && !s.moving && near && !s.unlockedThisVisit
            && (s.bleNear || nearHeld)
            && (s.now - s.lastUnlockAt) > c.unlockCooldownMs {
            return UNLOCK
        }

        // ② 确实走远了 → 锁车。必须本次到访真的到过车旁，
        // 否则车停别处会无限下发锁车指令。
        let farHeld = s.farSince > 0 && (s.now - s.farSince) >= c.awayMs
        if c.autoLock && !s.armed && !s.moving && s.visited && !near && far && farHeld
            && (s.now - s.lastLockAt) > c.lockCooldownMs {
            return LOCK
        }

        return NONE
    }

    /// 给界面用的一句话：「距车 8 米（误差 ±5 米）」
    static func distanceText(_ meters: Double) -> String {
        if meters.isNaN { return "—" }
        if meters < 1000 {
            return String(format: "距车 %.0f 米", meters)
        }
        return String(format: "距车 %.1f 公里", meters / 1000)
    }
}


// ==========================================================================
//  SXKC/Core/Loc.swift  ——  定位服务
// ==========================================================================

/// 手机侧定位。只负责「我现在在哪、这个点准不准、值不值得信」，
/// 距离与门限判定全在 `Geo` 里做。
///
/// 两档模式，由界面上的开关切换（存在 `StoreKey.locBg`）：
/// - **仅前台**（默认）：App 在屏幕上时才更新，切后台就停，几乎不耗电；
/// - **前台 + 后台**：`allowsBackgroundLocationUpdates` 打开，锁屏也会继续收点，
///   代价是系统状态栏会出现定位箭头、耗电明显上升。
///
/// 后台模式必须在 Info.plist 里声明 `UIBackgroundModes: location`，否则设置
/// `allowsBackgroundLocationUpdates = true` 会**直接崩溃**。工程里已经加上了。
final class Loc: NSObject, CLLocationManagerDelegate {

    /// 精度档位。
    ///
    /// - `fine`：`NearestTenMeters` + 5~10 米位移。判 10 米门限必须用这一档。
    /// - `coarse`：`HundredMeters` + 100 米位移。人在几公里外时，判 10 米毫无意义，
    ///   但「有没有回到车附近」必须有数 —— 这一档耗电只有细档的十分之一。
    enum Mode {
        case fine
        case coarse
    }

    private let m = CLLocationManager()

    private(set) var lat = 0.0
    private(set) var lng = 0.0
    /// 水平精度半径（米）。没拿到点时是 9999
    private(set) var acc = 9999.0
    private(set) var fixAt: Int64 = 0
    private(set) var auth: CLAuthorizationStatus = .notDetermined
    /// 是否申请了后台持续定位
    private(set) var background = false
    private(set) var running = false
    /// 当前精度档位
    private(set) var mode: Mode = .fine

    /// 当前正在监听的围栏（以车为圆心）。nil = 没在监听
    private var fence: CLCircularRegion?

    /// 每次拿到新点、以及授权状态变化时回调
    var onChange: (() -> Void)?
    /// 进出围栏时的回调（进 = true 说明人回到车附近了）
    var onFence: ((Bool) -> Void)?

    override init() {
        super.init()
        m.delegate = self
        m.desiredAccuracy = kCLLocationAccuracyNearestTenMeters
        m.distanceFilter = 5
        // 后台模式必须关掉「自动暂停」，否则系统会在人站着不动时把定位停掉，
        // 再想判「离开」就没数据了
        m.pausesLocationUpdatesAutomatically = false
        m.activityType = .other
        auth = m.authorizationStatus
        applyMode()
    }

    var authorized: Bool {
        return auth == .authorizedWhenInUse || auth == .authorizedAlways
    }

    /// 后台定位真正生效，除了打开开关，还得拿到「始终允许」
    var backgroundActive: Bool {
        return background && auth == .authorizedAlways
    }

    var statusText: String {
        switch auth {
        case .notDetermined:
            return "未授权 · 点一下开启定位"
        case .denied, .restricted:
            return "定位被拒绝 · 请到系统设置里打开"
        case .authorizedAlways:
            return (background ? "前台 + 后台" : "已授权（当前只用前台）") + modeSuffix
        case .authorizedWhenInUse:
            return (background ? "仅前台 · 后台需要「始终允许」" : "仅前台") + modeSuffix
        @unknown default:
            return "未知状态"
        }
    }

    private var modeSuffix: String {
        return mode == .coarse ? " · 围栏外低精度" : ""
    }

    // MARK: 权限

    func askPermission() {
        if auth == .notDetermined {
            m.requestWhenInUseAuthorization()
            return
        }
        if background && auth == .authorizedWhenInUse {
            // iOS 要求先有「使用期间」再升级到「始终」，系统会弹第二次
            m.requestAlwaysAuthorization()
        }
    }

    /// 切换前台 / 前后台模式。会立刻重启定位，让新参数生效。
    func setBackground(_ on: Bool) {
        if background == on && running { return }
        background = on
        m.allowsBackgroundLocationUpdates = on
        m.showsBackgroundLocationIndicator = on
        applyMode()
        if on && auth == .authorizedWhenInUse {
            m.requestAlwaysAuthorization()
        }
        if running {
            m.stopUpdatingLocation()
            m.startUpdatingLocation()
        }
    }

    /// 切精度档位。只有真的变了才动硬件参数。
    func setMode(_ target: Mode) {
        if mode == target { return }
        mode = target
        applyMode()
        // 档位变化要重启一次，否则 accuracy 要等下一个点才生效
        if running {
            m.stopUpdatingLocation()
            m.startUpdatingLocation()
        }
    }

    /// 把当前档位对应的参数写进 manager。
    ///
    /// 两档都不牺牲「够不够判」：细档 10 米精度 + 5/10 米位移；
    /// 粗档 100 米精度 + 100 米位移 —— 后者只看「还在不在围栏外」，不需要更细。
    private func applyMode() {
        switch mode {
        case .fine:
            m.desiredAccuracy = kCLLocationAccuracyNearestTenMeters
            m.distanceFilter = background ? 10 : 5
        case .coarse:
            m.desiredAccuracy = kCLLocationAccuracyHundredMeters
            m.distanceFilter = 100
        }
    }

    // MARK: 地理围栏

    /// 以车为圆心挂一个围栏。
    ///
    /// 为什么用它替代「常开 GPS」：iOS 的 region monitoring 是**系统级**的，
    /// 由基站 / WiFi 变化驱动，App 被挂起也能唤醒，几乎不耗电。
    /// 进围栏时才把 GPS 拉起来，出围栏就降档 —— 精度只在需要时花钱。
    ///
    /// 半径最小 100 米（系统下限），这里用 300 米：给「回家 / 到公司」留足提前量。
    func startFence(lat: Double, lng: Double, radius: Double = 300) {
        guard CLLocationManager.isMonitoringAvailable(for: CLCircularRegion.self) else { return }
        if let old = fence {
            m.stopMonitoring(for: old)
        }
        let center = CLLocationCoordinate2D(latitude: lat, longitude: lng)
        let r = max(100, min(radius, 1000))
        let region = CLCircularRegion(center: center, radius: r, identifier: "sxkc.car")
        region.notifyOnEntry = true
        region.notifyOnExit = true
        fence = region
        m.startMonitoring(for: region)
        // 显著位置变化是围栏的兜底：系统偶尔会漏掉 region 回调，
        // 而「换了个基站」这种粗粒度事件几乎不会漏，且同样不耗电。
        m.startMonitoringSignificantLocationChanges()
    }

    func stopFence() {
        if let f = fence {
            m.stopMonitoring(for: f)
        }
        fence = nil
        m.stopMonitoringSignificantLocationChanges()
    }

    /// 当前是否挂着一个指向该坐标的围栏（避免每拍都 stop/start）
    func fenceMatches(lat: Double, lng: Double) -> Bool {
        guard let f = fence else { return false }
        let d = CLLocation(latitude: lat, longitude: lng)
            .distance(from: CLLocation(latitude: f.center.latitude, longitude: f.center.longitude))
        return d < 50
    }

    // MARK: 启停

    func start() {
        askPermission()
        guard authorized else { return }
        if running { return }
        running = true
        m.startUpdatingLocation()
    }

    func stop() {
        if !running { return }
        running = false
        m.stopUpdatingLocation()
    }

    // MARK: 代理

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let l = locations.last else { return }
        // 负的精度表示这个点无效
        if l.horizontalAccuracy < 0 { return }
        let t = Int64(l.timestamp.timeIntervalSince1970 * 1000)

        // 手里那个点如果还很新鲜、而且比新点准，就别用新点覆盖
        if fixAt > 0 && (CarAPI.nowMs() - fixAt) < 5000 && l.horizontalAccuracy > acc {
            return
        }

        lat = l.coordinate.latitude
        lng = l.coordinate.longitude
        acc = l.horizontalAccuracy
        fixAt = t
        onChange?()
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        auth = manager.authorizationStatus
        if authorized && running {
            manager.startUpdatingLocation()
        }
        onChange?()
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        // 定位失败不要停：可能只是暂时没信号，下一拍还会来
    }

    func locationManager(_ manager: CLLocationManager, didEnterRegion region: CLRegion) {
        guard region.identifier == "sxkc.car" else { return }
        // 回到车附近：升到细档，让判距能真正算出 10 米
        setMode(.fine)
        if !running {
            start()
        } else {
            manager.stopUpdatingLocation()
            manager.startUpdatingLocation()
        }
        onFence?(true)
    }

    func locationManager(_ manager: CLLocationManager, didExitRegion region: CLRegion) {
        guard region.identifier == "sxkc.car" else { return }
        // 离开围栏：降到粗档省电。注意**不能停掉定位** ——
        // 判「走远了该锁车」还要靠它给出方向，只是不需要 10 米级的精度了。
        setMode(.coarse)
        onFence?(false)
    }
}


// ==========================================================================
//  SXKC/Core/Logic.swift  ——  判定逻辑（门位闸门在这里）
// ==========================================================================

/// 自动控车的纯决策逻辑。与 Android 版 Logic.java 一一对应，可直接对着单测核对。
///
/// 全部是纯函数：不碰 IO、不碰线程、不存状态，只回答一个问题——
/// 「此刻该开锁、该锁车，还是什么都不做」。
///
/// 关键前提（实车验证）：车机**不广播**带绑定 ID 的名字，所以「扫到广播 = 车在旁边」
/// 这条判据不成立。靠近与否只能靠「连上之后的 RSSI」判断。
enum Logic {

    static let NONE = 0
    static let UNLOCK = 1
    static let LOCK = 2

    /// 通道：蓝牙（快、不依赖网络）
    static let CH_BLE = 1
    /// 通道：网络（蓝牙够不着或蓝牙失败后的兜底）
    static let CH_NET = 2

    // MARK: 指令通道模式（1.26）

    /// 智能：蓝牙优先，够不着自动转网络，够得着时两条并发。默认值。
    static let MODE_SMART = 0
    /// 仅蓝牙：一条网络指令都不发。省流量、不受云端抖动影响，
    /// 代价是蓝牙连不上时这一笔就放弃（不会偷偷走网络）。
    static let MODE_BLE = 1
    /// 仅网络：指令全走云端。蓝牙仍然连着，只用来读车锁 / 门位状态帧 ——
    /// 不读状态就没有「车现在锁没锁」，整个判定都无从谈起。
    static let MODE_NET = 2

    static func modeName(_ m: Int) -> String {
        if m == MODE_BLE { return "仅蓝牙" }
        if m == MODE_NET { return "仅网络" }
        return "智能"
    }

    /// 按模式挑选下发通道。模式是硬约束，不参与「够不够得着」的判断 ——
    /// 用户选了仅蓝牙，就不该有任何一条指令偷偷走网络。
    static func pickCh(_ mode: Int,
                       unlock: Bool,
                       hasTarget: Bool,
                       connected: Bool,
                       rssiAgeMs: Int64,
                       rssi: Int,
                       _ c: Cfg?) -> Int {
        if mode == MODE_BLE { return CH_BLE }
        if mode == MODE_NET { return CH_NET }
        return unlock
            ? unlockChannel(hasTarget: hasTarget, connected: connected,
                            rssiAgeMs: rssiAgeMs, rssi: rssi, c)
            : lockChannel(hasTarget: hasTarget, connected: connected,
                          rssiAgeMs: rssiAgeMs, rssi: rssi, c)
    }

    /// 这个模式下是否允许并发。仅蓝牙 / 仅网络都是单通道，谈不上竞速。
    static func modeAllowsRace(_ mode: Int) -> Bool {
        return mode == MODE_SMART
    }

    /// 一次决策所需的全部输入
    struct St {
        var connected = true
        var armedKnown = false
        var armed = false
        var moving = false
        var busy = false
        var fresh = false
        /// RSSI 本身是否新鲜（10 秒内读到过）。
        ///
        /// 1.26 起与 `fresh`（状态帧新鲜）分开：状态帧 3 秒一帧，但车机在省电、
        /// 刚回连、或只推了半帧的情况下，`fresh` 会是 false，而此时 RSSI 明明
        /// 强得贴车。原来 `near` 同时要求两者，结果就是「人站在车门上，车不开」。
        var rssiFresh = false
        /// 这一拍的 RSSI。1.28 起引擎填的是**未平滑**的原始读数（拿到读数时），
        /// 只有读不到新值时才退回平滑值 —— 平滑有 17 秒时间常数，判开锁用它
        /// 等于让用户在门口多站半分钟。
        var rssi = -127
        /// 原始读数连续两拍上升（1.28）。配合「差 4dB 也认」把走近的过程提前识别。
        var rssiTrendUp = false
        var now: Int64 = 0
        var lastSeen: Int64 = 0
        /// 最近一次判定「在近处」的时刻；离开计时以它为准
        var lastNearAt: Int64 = 0
        var lastUnlockAt: Int64 = 0
        var lastLockAt: Int64 = 0

        /// 自上次锁车成功以来，是否在范围内出现过（防止"车不在身边"也去锁车）
        var visited = false
        /// 本次到访已经自动开过锁（防止车辆自身回锁后又被反复开锁）
        var unlockedThisVisit = false
        /// 车锁状态最近一次「未锁 → 已锁」翻转的时刻（毫秒）。
        ///
        /// 1.26 新增。这个时间决定「车自己上锁后，人还在车旁多久才允许再开」：
        /// 原来一律要「走开 30 秒再回来」，于是下车关门、车一自锁，人就再也
        /// 拉不开门了 —— 用户说的罚站，很多是这一条。自锁回环只发生在几秒内，
        /// 用几秒的持续在旁作确认，既挡住回环又不会把人关在门外（1.51 起 3 秒）。
        ///
        /// 1.52 起还要配合 `flipRssi` 判方向 —— 只看时间分不清「停下来拿东西」
        /// 和「锁好车走人」，两者在自锁那一刻都站在车边。
        var flipAt: Int64 = 0
        /// 自锁那一刻的信号读数（dBm）。-127 表示当时没有新鲜读数。
        ///
        /// 用途只有一个：放行时比对，确认人**没有在走远**。
        /// 绕车拿东西掉 8~12dB，走向电梯掉 10dB 以上，站在门边基本不动。
        var flipRssi = -127
        /// 本次到访是否已经用过「车自锁后自动放行一次」的额度（1.54）。
        ///
        /// 以前这条放行没有次数上限：车只要自己锁上一次，2 秒后就在车边打开，
        /// 车机无操作再自锁，又打开 —— 站在车边就是无限的「锁—开—锁—开」。
        /// 现在一次到访只放行一次，走开 30 秒（新到访）才重新给额度。
        var flipUnlockUsed = false
        /// 连续多少拍判定为「已离开」，用于抗丢包
        var awayTicks = 0
    }

    struct Cfg {
        var autoUnlock = true
        var autoLock = true
        var thr = -72
        var awayMs: Int64 = 30000
        var freshMs: Int64 = 10000
        /// 开锁冷却（1.28 起默认 0，即**没有冷却**）。
        ///
        /// 冷却本来是为了挡住「门在 10 米线上抖 → 开了又锁、锁了又开」。
        /// 但真正挡住这个的是 `unlockedThisVisit`：一次到访只开一次，要等走开
        /// 30 秒或车自锁后 2 秒（且没在走远）才重置。冷却叠在上面只剩一个副作用 ——
        /// 刚锁完车转身要拿东西，60 秒内怎么都不给开。所以取消。
        var unlockCooldownMs: Int64 = 0
        var lockCooldownMs: Int64 = 60000
        var awayConfirmTicks = 3

        /// 车辆自己上锁后，是否允许自动再开一次（1.55，设置页可关）。
        var selfUnlock = true
        /// 自锁后等多久才判要不要开（毫秒）。默认 2 秒，设置页可调 1~10 秒。
        var flipWaitMs: Int64 = 2000

        /// 蓝牙锁车的距离门限（dBm）。离开判定触发时，如果最近一次读到的信号还强于它，
        /// 说明人还没走远、蓝牙大概率连得上，就先走蓝牙；否则直接走网络，别白等连接超时。
        var bleThr = -90
        /// 断开之后多久之内还认为「值得为锁车重连一次」
        var bleReachMs: Int64 = 20000
        /// 信号已弱于 `bleThr` 时的「加速离开」门槛：到这个程度人肯定不在车边了，
        /// 不必再等满 `awayMs`（原来转身走开要等 30 秒才锁，体感很慢）。
        var fastAwayMs: Int64 = 5000
    }

    /// 纯函数式决策；会顺带更新 St 里的 visited / awayTicks / unlockedThisVisit / lastNearAt。
    static func decide(_ s: inout St, _ c: Cfg) -> Int {
        // 先用「上一拍」的近处时刻算是否已经离开，再刷新 lastNearAt。
        // 反过来的话，刚走近的那一拍 lastNearAt 已被刷成 now，awayLong 永远是 false，
        // 「走开很久再回来」就再也不会触发开锁了。
        let nearRef = s.lastNearAt > 0 ? s.lastNearAt : s.lastSeen
        let awayLong = nearRef > 0 && (s.now - nearRef) > c.awayMs

        // 「在车旁」= 连着、信号强于开锁门限，且**状态帧或 RSSI 有一份是新的**。
        //
        // 1.26 改掉「必须状态帧新鲜」：状态帧断了但 RSSI 还在刷，说明车机就在旁边
        // 只是不肯推帧（车机省电、刚回连、地库信号差）。这时人拉门把手，车不开 ——
        // 用户看到的就是「罚站」。RSSI 强于门限本身已经足够证明人在车边。
        // 1.28：差 4dB 但正在走强，也算「到了」。
        //
        // 走近时原始读数会先跳上去，而平滑值要十几秒才跟上来（见 Cfg 注释）。
        // 门槛不必等它稳稳越过：趋势成立时给 4dB 宽限，既提前识别，
        // 又不至于把站在 10 米外的路人算成「贴车」。
        let reach = s.rssi >= c.thr
            || (s.rssiTrendUp && s.rssi >= c.thr - TREND_SLACK_DB)
        let near = s.connected && reach && (s.fresh || s.rssiFresh)
        if near {
            s.visited = true
            s.awayTicks = 0
            s.lastNearAt = s.now
        } else {
            s.awayTicks += 1
        }

        // 加速离开：信号已经弱到「绝不可能贴在车边」时，不必再等满 awayMs。
        // 只缩短确认时间，判据本身没变。
        var awayLongNow = awayLong
        if !near && s.fresh && s.rssi < c.bleThr && nearRef > 0
            && (s.now - nearRef) > c.fastAwayMs {
            awayLongNow = true
        }

        // 离开得足够久 → 下一次靠近算「新的一次到访」，允许再开一次锁
        if awayLongNow {
            s.unlockedThisVisit = false
            // 走开这么久 = 新的一次到访，自锁放行的额度也重新给
            s.flipUnlockUsed = false
            // 1.56：新到访连旧的「自锁时刻」一起丢掉，别让上一轮的 flipAt 继续
            // 参与这一轮的方向门控（否则基准信号是旧位置的）。
            s.flipAt = 0
            s.flipRssi = -127
        }

        // 车刚自锁、人却一直待在车旁 → 解除「本次到访已开过」的抑制。
        //
        // 现场：下车关门，车辆自动上锁（未锁→已锁），人转身想在副驾拿包。
        // 1.25 及以前这里要把「走开 30 秒」当解除条件，于是门怎么拉都不开。
        // 1.26 改成「在车旁持续 20 秒」，挡住回环但还是要干站 20 秒。
        // 1.51 压到 3 秒；1.52 又加了一道方向门控 —— 只看时间的话，锁好车
        // 正往电梯走的你也会被判成「要上车」，车就在身后自己弹开。
        //
        // 方向门控：自锁那一刻记下 `flipRssi`，放行时要求当前读数没有掉超过
        // `FLIP_RSSI_SLACK_DB`。走人 → 掉 8dB 以上 → 不解除，等 30 秒后正常锁车。
        // 没有新鲜读数时宁可不解（下一条：等下次靠近），也不要在你走的时候开。
        // 1.54：**一次到访只放行一次**（`flipUnlockUsed`）。
        //
        // 没有这个额度时，站在车边就是死循环：车自己锁上一次 → 2 秒后打开 →
        // 用户没上车、车机无操作又自锁 → 又打开。竞速路径还会先乐观地把
        // `armed` 改成 false，下一帧真实状态回来就又算一次「刚自锁」，
        // 于是 5 秒一轮、无限重复 —— 现场看到的就是「一直锁车开锁反复」。
        // 额度在走开 30 秒（`awayLongNow`）后重置，不影响「下车拿东西」那次。
        if c.selfUnlock && s.armed && s.unlockedThisVisit && near && s.flipAt > 0
            && !s.flipUnlockUsed
            && (s.now - s.flipAt) > c.flipWaitMs {
            // 自锁时没读到信号 → 退化成「现在确实是贴着车」才放行
            let notWalkingAway: Bool
            if s.flipRssi > -120 {
                notWalkingAway = s.rssiFresh && s.rssi >= s.flipRssi - FLIP_RSSI_SLACK_DB
            } else {
                notWalkingAway = s.rssiFresh && s.rssi >= c.thr
            }
            if notWalkingAway {
                s.unlockedThisVisit = false
                s.flipUnlockUsed = true
            }
        }

        if s.busy || !s.armedKnown {
            return NONE
        }

        // ① 靠近且已锁 → 开锁
        if c.autoUnlock && s.armed && !s.moving && near && !s.unlockedThisVisit
            && (s.now - s.lastUnlockAt) > c.unlockCooldownMs {
            return UNLOCK
        }

        // ② 确认离开 → 落锁。必须曾经真的靠近过，否则车停别处会无限下发锁车
        // 1.22 起不再要求「连续 N 拍判远」：iOS 是事件驱动的，两次判定可能隔几分钟
        // 也可能隔 80 毫秒，「3 拍」在这里毫无意义。时间条件（awayMs=30 秒）才是确认。
        if c.autoLock && !s.armed && !s.moving && s.visited && !near && awayLongNow
            && (s.now - s.lastLockAt) > c.lockCooldownMs {
            return LOCK
        }

        return NONE
    }

    /// 锁车通道选择：**默认蓝牙优先**，够不着才直接走网络。
    ///
    /// 判断依据是「还连得上吗」，不是「离车多远」——RSSI 只能粗略折成距离，
    /// 而 BLE 能不能连才是决定 0.2 秒发出还是白等 13 秒超时的关键。
    ///
    /// - Parameters:
    ///   - hasMac: 是否已记住车机（iOS 上是已保存的 peripheral identifier）
    ///   - rssiAgeMs: 距上次读到 RSSI 过去了多久；没读过传 -1
    static func lockChannel(hasTarget: Bool,
                            connected: Bool,
                            rssiAgeMs: Int64,
                            rssi: Int,
                            _ c: Cfg?) -> Int {
        guard hasTarget else { return CH_NET }
        if connected { return CH_BLE }
        guard let c = c, rssiAgeMs >= 0 else {
            // 从没读到过信号：不知道远近，宁可走网络也别赌 13 秒超时
            return CH_NET
        }
        if rssiAgeMs <= c.bleReachMs && rssi >= c.bleThr {
            // 刚断开不久，且断开前信号还不错 → 值得花 ~1 秒重连一次
            return CH_BLE
        }
        return CH_NET
    }

    /// 开锁通道选择：**同样默认蓝牙优先**，但门槛比锁车宽松。
    ///
    /// 区别的原因：开锁时人一定在车旁（或马上要用车），蓝牙连接只要 ~0.5 秒，
    /// 而锁车时人正在走远，赌一次连接可能白等 13 秒。
    /// 所以这里只在「有明确证据表明够不着」时才跳过蓝牙：
    /// 没记住车机、或断开已久且断开前信号已经很弱。
    /// 没有信号记录（刚装好 / 诊断页连的）不算证据，照样先试蓝牙。
    static func unlockChannel(hasTarget: Bool,
                              connected: Bool,
                              rssiAgeMs: Int64,
                              rssi: Int,
                              _ c: Cfg?) -> Int {
        guard hasTarget else { return CH_NET }
        if connected { return CH_BLE }
        guard let c = c, rssiAgeMs >= 0 else {
            // 不知道远近 → 按"优先蓝牙"试一次，连不上会自动转网络
            return CH_BLE
        }
        if rssiAgeMs <= c.bleReachMs && rssi >= c.bleThr {
            return CH_BLE
        }
        return CH_NET
    }

    static func channelName(_ ch: Int) -> String {
        return ch == CH_BLE ? "蓝牙" : "网络"
    }

    // MARK: - 双通道竞速（1.16）

    /// 这一笔该不该「两条通道同时发」。
    ///
    /// 竞速能成立的前提是两条通道**都还够得着**：没有网络会话、没有车机标识、
    /// 蓝牙明显够不着时，起竞速等于白开一次连接。只有一条路时单通道更快也更省电。
    ///
    /// **启动 / 熄火永远不竞速**（写死在调用方）：那两条不幂等，重复触发会伤启动机。
    static func shouldRace(hasTarget: Bool,
                           connected: Bool,
                           rssiAgeMs: Int64,
                           rssi: Int,
                           hasSession: Bool,
                           _ c: Cfg?) -> Bool {
        guard hasTarget, hasSession else { return false }
        if connected { return true }
        guard let c = c, rssiAgeMs >= 0 else {
            // 从没读到过信号：希望不明，但并发一次不亏
            return true
        }
        return rssiAgeMs <= c.bleReachMs && rssi >= c.bleThr
    }

    /// 门没关严就落锁 == 没锁。
    ///
    /// 门没关严就落锁 == 没锁。
    ///
    /// 门位已经逆出来了：状态帧 `body[3]` 低 4 位非零 = 有车门开着。
    /// 这台车机不区分具体是哪一扇门（开任意一门，四位全置 1，原版 App 上也是四个门一起亮），
    /// 所以只看"有没有门开着"，不看是哪一扇。
    ///
    /// `doorKnown` 由调用方保证"这份门位是新鲜的" —— 断连、省电熄屏之后门位会停在旧值上，
    /// 拿过期数据拦锁车比不拦更危险，那种情况要传 false。
    static func doorBlocksLock(doorKnown: Bool, doorOpen: Bool) -> Bool {
        return doorKnown && doorOpen
    }

    /// 围栏外的降耗判据：只有「确实离得很远、且结论可信」时才允许降到粗档。
    ///
    /// - Parameters:
    ///   - dist: 手机与车的距离（米），NaN 表示算不出来
    ///   - acc: 手机定位精度（米）
    ///   - fenceM: 围栏半径（米）
    static func canGoCoarse(dist: Double, acc: Double, fenceM: Double) -> Bool {
        if dist.isNaN || fenceM <= 0 { return false }
        if acc > 500 { return false }
        // 留 20% 余量：漂到围栏边上就先升档，别等真的走到车边才反应
        return dist > fenceM * 1.2
    }

    /// 「车锁状态由未锁翻成已锁」的那一刻，人是不是就在车旁？
    ///
    /// 这个判断专门用来堵一个很危险的误触发：熄火下车、关门后车辆**自己上锁**，
    /// 此时手机还在裤兜里（蓝牙连着、信号很强）。若不做处理，下一拍就会判定
    /// 「靠近 + 已锁 + 本次到访还没开过」→ 立刻把车又解开。
    ///
    /// 判据不能只看「已锁 + 靠近」，因为「走向一辆本来就锁着的车」也是这个形状，
    /// 那种情况必须正常开锁。区别在于：车辆自锁会发生一次 **false → true 的翻转**，
    /// 而走向一辆锁着的车没有翻转。
    static func suppressUnlockOnArmedFlip(wasArmed: Bool, nowArmed: Bool, near: Bool) -> Bool {
        return !wasArmed && nowArmed && near
    }

    /// 1.22 收紧版：只要「车锁由未锁翻成已锁」就抑制本次到访的自动开锁，不再看是否判近。
    ///
    /// 为什么去掉 near：手机落在车里、蓝牙刚好断过一次，都会让「判近」失败，
    /// 于是抑制失效，下一拍就是「靠近 + 已锁 + 未开过」→ 车自己弹开。
    /// 而「从没锁变成已锁」本身就说明刚才有人在车边动过它，此时立刻解锁几乎总是错的。
    ///
    /// 不会误伤正常开锁：真正走开后 `unlockedThisVisit` 会被重置，下次走近照常开；
    /// 人就在车边想开锁时，手动按钮一直可用。
    static func suppressUnlockOnFlip(wasArmed: Bool, nowArmed: Bool) -> Bool {
        return !wasArmed && nowArmed
    }

    // MARK: iOS 专用的「靠近」判定

    /// 「靠近」在 iOS 上怎么算。三级判据，缺证据就不许说「近」。
    ///
    /// 1. **有新鲜 RSSI**（10 秒内读到过）→ 严格按用户设的门限。这是唯一有物理含义的距离证据。
    /// 2. **没有 RSSI，但最近 15 秒收到过 ≥3 帧状态帧** → 链路干净，判近。
    ///    穿墙时丢包率会明显上升（3 秒一帧变成 6~15 秒一帧），这条正好挡住
    ///    「人在楼上 / 地库另一层、车在下面、蓝牙却连着」的那种误判。
    /// 3. **两个证据都没有** → 返回 false。未知不等于近。
    ///
    /// 为什么不能再用「连着就算近」：iOS 后台 `readRSSI` 会被限流甚至直接不回调，
    /// 旧口径等于「永远判近」。地库里 GPS 失效、蓝牙穿墙连着 → 车直接被解开，
    /// 而人根本不在车边。宁可这一次不开锁（用户掏手机点一下），
    /// 也不能在没有证据的时候把车打开。
    static func nearAssumeByLink(rssi: Int, thr: Int, fresh: Bool, frameCount: Int) -> Bool {
        if fresh { return rssi >= thr }
        return frameCount >= 3
    }

    /// 统计「最近这段时间收到几帧状态帧」用的窗口。车机 3 秒一帧，15 秒正常能收到 4~5 帧。
    static let FRAME_WINDOW_MS: Int64 = 15000

    /// RSSI 多旧就算「没有新鲜值」。车机 3 秒一帧，10 秒已经足够宽裕。
    static let RSSI_FRESH_MS: Int64 = 10000

    // MARK: 蓝牙优先策略（1.25）

    /// 蓝牙信号在「判可用」这件事上的有效期，比 `RSSI_FRESH_MS` 宽得多。
    ///
    /// 为什么不能直接用 10 秒：RSSI 读不到**不等于**信号没了。iOS 在后台会限流
    /// `readRSSI`，安卓那边读数本身也是 15 秒一次。拿「10 秒没读到」当「信号断了」，
    /// 结果是定位反复启停 —— 省下来的电又全花在 GPS 上了。
    ///
    /// 60 秒的旧读数照样能用：这个值只跟 -90 比，而人在 60 秒内不会从车边走到穿墙距离。
    static let BLE_USABLE_HOLD_MS: Int64 = 60000

    /// 走远锁车的距离门槛下限（米）。
    ///
    /// 为什么从 30 提到 100：这一版把锁车改成「蓝牙彻底没信号 **且** 定位确认在
    /// 这个距离之外」，两个条件必须同时成立。30 米时城区 GPS 只能给到 ±50 米，
    /// 「算出来 30 米」可能是 80 米、也可能是 0 米，这个结论根本不能用。
    /// 100 米才允许下「就算误差全错，人也不在车边」的判断。
    ///
    /// 用户可以在界面上把 `geoFarM` 调得更大，但不会被调到它以下 —— 见 `farLockM(_:)`。
    static let FAR_LOCK_M: Double = 100

    /// 实际生效的锁车距离门槛。低于 `FAR_LOCK_M` 的设置一律按 `FAR_LOCK_M` 算。
    static func farLockM(_ userValue: Double) -> Double {
        if !userValue.isFinite || userValue <= 0 { return FAR_LOCK_M }
        return max(FAR_LOCK_M, userValue)
    }

    /// 判「蓝牙还够用、不许锁车」所需的信号余量（dB），加在开锁门限之上。
    ///
    /// 为什么不是「-90 以上都算有信号」：蓝牙穿墙太容易。人在二楼、车在楼下，
    /// 链路还挂着，RSSI 从贴车的 -60 掉到 -80 左右。如果把 -80 也算「人在车边」，
    /// 就是典型的一夜不锁车 —— 定位说 40 米不够 100 米、蓝牙说还连着，
    /// 两边都不动作，而界面一切正常。只有**明显强于门限**才算人真在车边。
    static let BLE_REACH_SLACK_DB = 6

    /// 「信号正在走强」时对开锁门限的宽限（dB）。
    ///
    /// 走近的那几秒里原始读数已经跳到 -72 附近，但用户还想再稳一点才认；
    /// 4dB 大约是「一步之内」的差别，配合趋势判断能把开锁提前 5~15 秒。
    static let TREND_SLACK_DB = 4

    /// 「连上即开」的最低信号底线（dBm）。
    ///
    /// 这条不是判据，是**止损**：连接建立后如果读到的第一个 RSSI 比它更弱，
    /// 说明手机和车之间隔着不止一堵墙（家里、楼上、隔壁车位），这一次不自动开。
    /// 贴在车门边时几乎不可能低于 -85 —— 那是穿两层混凝土的量级。
    static let CONNECT_MIN_RSSI = -85

    /// 车自己上锁之后，人还站在车旁要等多久才允许再开锁（毫秒）。
    ///
    /// 1.51：20 秒 → 3 秒。1.52：3 秒 → 2 秒，并加「方向门控」。
    ///
    /// 这个等待只为挡住「自锁 → 又开 → 又锁」的回弹，而回弹只在 1~3 秒内发生；
    /// 20 秒挡住回弹的同时也把人挡在门外 —— 下车关门、车自锁、你转身想拿副驾的包，
    /// 拉门不动，得干站 20 秒。现场反馈里「罚站」很大一部分就是这 20 秒。
    ///
    /// 只压缩时间会闯另一个祸：状态帧 3 秒一帧，3 秒后放行时你可能已经锁好车
    /// 在往电梯走，车会在身后自己弹开。所以放行必须同时满足「信号没明显走弱」
    /// （见 `St.flipRssi`）—— 停下拿东西的人信号持平或小幅波动，走人的人
    /// 3 秒内至少退 3 米、掉 10dB 上下。
    ///
    /// 取 2 秒而不是 3 秒：判定只在状态帧到达时跑（3 秒一帧），阈值留一格容差，
    /// 保证自锁后的**下一帧**就能放行，实际生效仍在 3 秒上下。
    static let UNLOCK_SUPPRESS_MS: Int64 = 2000

    /// 刚下发过开锁/锁车之后多久之内，状态帧回到「已锁」不算「车辆自锁」。
    ///
    /// 竞速路径在指令受理后会把 `armed` 先乐观地置成 false，真实状态帧一回来
    /// 就构成一次 false→true 的假翻转。这种回声如果按「车辆自锁」处理，2 秒后
    /// 又会自动开锁，形成 5 秒一轮的死循环（现场「一直锁车开锁反复」）。
    /// 取 8 秒：状态帧 3 秒一帧，指令回声通常 2~4 秒就到齐了。
    static let SELF_LOCK_ECHO_MS: Int64 = 8000

    /// 判定「没有走远」的信号容差（dB）。
    ///
    /// 取 8 的依据：自锁那一刻人贴车门，约 -50dBm；
    /// - 在车周围绕到副驾/后备箱（3~4 米）→ 掉到 -58~-62，差 8~12dB
    /// - 直接走向电梯（3 秒至少 3 米）→ 掉 10dB 以上
    /// 8dB 能放过「绕车拿东西」，又拦得住「抬脚走人」。
    /// 取 5 会误伤绕车的人，取 12 就拦不住慢走的人。
    static let FLIP_RSSI_SLACK_DB = 8

    /// 蓝牙信号是否「实质可用」：连着、有读数、且明显强于开锁门限。
    ///
    /// - Parameter unlockThr: 用户设的开锁信号门限（默认 -72），这里再留
    ///   `BLE_REACH_SLACK_DB` 的余量，实际门槛是 -78。
    static func bleUsable(connected: Bool, rssiFresh: Bool, rssi: Int, unlockThr: Int) -> Bool {
        guard connected, rssiFresh else { return false }
        return rssi >= unlockThr - BLE_REACH_SLACK_DB
    }

    /// 蓝牙信号是否**足够开锁**：连着、读数新鲜、且达到用户设的开锁门限。
    ///
    /// 1.26 把这件事从 `bleUsable` 里拆出来。原来只有一个「可用」，它同时兼职：
    ///   - 省电：可用就停定位
    ///   - 锁车否决：可用就不锁车
    ///   - 开锁：可用就当人在车边
    ///
    /// 前两件要宽松（-78 也算，避免定位反复启停、避免误锁），第三件必须严格
    /// （到 `thr` 才算，否则门开不了）。混用之后，-78~-72 这一段成了黑洞：
    /// 定位被停掉、开锁又不达标 —— 人站在车门边，App 什么都不做。
    ///
    /// - Parameter rssiFresh: 这里的「新鲜」用 10 秒窗口（`RSSI_FRESH_MS`），
    ///   比 `bleUsable` 的 60 秒严。开锁要的是「此刻信号确实强」，不是「一分钟前强过」。
    static func bleStrong(connected: Bool, rssiFresh: Bool, rssi: Int, unlockThr: Int) -> Bool {
        guard connected, rssiFresh else { return false }
        return rssi >= unlockThr
    }

    /// 走远锁车的最终判据。
    ///
    /// **蓝牙优先的含义就在这里**：只要蓝牙还有可用信号，就绝不锁车 ——
    /// 人在车边、在车上拿东西、在车旁打电话，蓝牙都连着，这些场景一律不锁。
    /// 只有蓝牙没了，才轮到定位说话。
    ///
    /// - Parameters:
    ///   - bleUsable: 蓝牙此刻是否还有可用信号
    ///   - geoUsable: 定位这套数据此刻能不能用（授权、新鲜度、精度都在 `Geo.usable` 里挡）
    ///   - dist: 手机与车的直线距离（米），NaN 表示算不出来
    ///   - farM: 距离门槛，取 `farLockM(_:)`
    ///   - awayLong: 距上次判近是否已超过 `awayMs`。**只给定位用不了的人兜底** ——
    ///     没给定位授权的用户不能永远不锁车，那比误锁危险得多。
    static func farLockReady(bleUsable: Bool, geoUsable: Bool, dist: Double,
                             farM: Double, awayLong: Bool) -> Bool {
        if bleUsable { return false }
        if geoUsable && dist.isFinite { return dist >= farM }
        return awayLong
    }

    /// 1.29：定位判远这条**捷径**能不能真的下发锁车。
    ///
    /// `decideAction` 在蓝牙不可用时用 farLockReady 直接返回 LOCK，不经过 `decide`。
    /// 1.28 就是这样把「锁车成功之后还一直锁车」放出来的：人走远后
    /// 「蓝牙断 / 距离够远 / 离开够久」永远成立，于是每拍都算出 LOCK，
    /// 而 `decide` 里的 armed / visited / 冷却三道闸门全被绕过去了。
    /// 这里把闸门补回来，做成纯函数，两端共用同一组单测向量。
    static func allowFarLock(armedKnown: Bool, armed: Bool, lockedThisVisit: Bool,
                             now: Int64, lastLockAt: Int64, cooldownMs: Int64) -> Bool {
        // 本次到访已经发过锁车：哪怕车机还没回状态帧，也不再自动下发
        if lockedThisVisit { return false }
        // 锁态已知且车已经锁着
        if armedKnown && armed { return false }
        // 刚发过锁车，冷却期内不重复
        if lastLockAt > 0 && (now - lastLockAt) < cooldownMs { return false }
        return true
    }

    // MARK: 车辆电源状态（1.30）
    //
    // 1.76：这是电车，没有发动机 / 怠速 / 转速。
    // `eng` 位（vst 0x10）实际含义是「车辆已启动（READY）/ 高压上电」。
    // 文案沿用用户熟悉的「已启动 / 熄火」两个词，含义等同「上电 / 下电」。

    /// 熄火（下电）
    static let VS_OFF = 0
    /// ACC 通电（钥匙拧到 ACC，车辆未启动）
    static let VS_ACC = 1
    /// 车辆已启动（READY，EV 无发动机）
    static let VS_ENGINE = 2
    /// 行驶中
    static let VS_RUNNING = 3

    /// 车辆当前是「熄火 / ACC 通电 / 已启动 / 行驶中」哪一档。
    ///
    /// 判定顺序不能反：行驶时 ACC 与启动位一定都是 1，
    /// 先看车速才能把「行驶」和「原地停着但已启动」分开。
    /// 与安卓 `Logic.vehicleState` 同语义，供双端共用向量测试。
    static func vehicleState(speedKph: Int, acc: Bool, eng: Bool) -> Int {
        if speedKph > 0 { return VS_RUNNING }
        if eng { return VS_ENGINE }
        if acc { return VS_ACC }
        return VS_OFF
    }

    /// 状态文案。没拿到 vst 时调用方显示「—」，不要用这个函数硬报「熄火」。
    static func vehicleStateText(speedKph: Int, acc: Bool, eng: Bool) -> String {
        switch vehicleState(speedKph: speedKph, acc: acc, eng: eng) {
        case VS_RUNNING: return "行驶中"
        case VS_ENGINE:  return "已启动"
        case VS_ACC:     return "ACC 通电"
        default:         return "熄火"
        }
    }

    /// 双通道并发之后，最多再重发几轮。每轮间隔 `VERIFY_WINDOW_MS`。
    /// 4 轮 ≈ 80 秒，足够覆盖地库、弱网、车机刚唤醒这几种慢响应。
    static let VERIFY_MAX_ROUNDS = 4

    /// **自动**锁车最多再补发几轮（1.50）。
    ///
    /// 手动锁车 4 轮是对的：人站在车边拉门把手，第一条被丢就该补。
    /// 但自动锁车不一样 —— 下发时人已经在走开，车机停车熄火后本来就是
    /// 每 183 秒才上报一次，20 秒等不到状态帧是**常态，不是故障**。
    /// 按 4 轮跑就是 5 条锁车指令 + 100 秒的查询风暴，用户看到的是「它一直在锁」，
    /// 而那些迟到的指令还可能落在人折返回车边之后，造成罚站。
    ///
    /// 所以自动锁车只补 1 次（合计最多 2 条指令），仍不确认就如实报「请手动核对」。
    static let AUTO_LOCK_MAX_ROUNDS = 1

    // MARK: 回执后的二次核实

    /// 没有待核实的事
    static let V_NONE = 0
    /// 车机状态已符合预期
    static let V_CONFIRMED = 1
    /// 不符合预期，但还来得及 → 补一次网络指令
    static let V_FALLBACK = 2
    /// 超出有效窗口 / 用户已经下过反向指令 / 已经补过一次 → 放弃
    static let V_EXPIRE = 3

    /// 待核实状态的有效期：实测回执到状态帧翻转是 2.5~3 秒，20 秒足够宽裕
    static let VERIFY_WINDOW_MS: Int64 = 20000

    /// 蓝牙指令拿到回执之后，用真实状态做二次核实。
    ///
    /// 为什么必须有这一步：实测「控制回执 code=0x00」只代表车机**收到了**，
    /// 车锁有没有真的动要看随后那一帧状态。出现过回执成功但车没锁的情况，
    /// 所以只信回执就直接报「已锁车」是假成功。
    ///
    /// 三种放弃情形都很关键，少一个就会出事故：
    /// - **超出窗口**：20 秒前那次锁车，不能拿现在"未锁"当依据，中间用户可能自己开过锁；
    /// - **意图已变**：核实锁车时若最近的指令是开锁，说明用户改主意了，再补锁就是违逆操作；
    /// - **已补过一次**：防止状态持续不符时无限补发，把同一条指令刷成刷屏。
    ///
    /// - Parameters:
    ///   - expectArmed: 这条指令期望的最终状态（锁车 true / 开锁 false）
    ///   - armedNow: 车机当前上报的状态
    ///   - ageMs: 距拿到回执过去了多久
    ///   - lastWasUnlock: 最近一次动作是不是开锁（用来判断意图有没有变）
    ///   - rounds: 这条指令已经补发过几次
    /// - 只允许补发 `VERIFY_MAX_ROUNDS - 1` 次，防止状态持续不符时无限补发。
    ///   1.22 是补一次就放弃，实测太急：地库里车机刚唤醒时第一次指令经常丢，
    ///   只补一次等于「开了两次都失败就再也不试」，用户走到车边打不开门。
    ///   现在给到 3 次，配合 20 秒窗口共 80 秒，覆盖慢响应场景，同时仍有硬上限。
    static func verify(expectArmed: Bool, armedNow: Bool, ageMs: Int64,
                       lastWasUnlock: Bool, rounds: Int) -> Int {
        if armedNow == expectArmed {
            return V_CONFIRMED
        }
        if ageMs > VERIFY_WINDOW_MS {
            return V_EXPIRE
        }
        // 最近一次动作的方向要和 expectArmed 一致，否则说明中间已经被反向操作覆盖
        let sameIntent = (lastWasUnlock != expectArmed)
        if !sameIntent {
            return V_EXPIRE
        }
        if rounds >= VERIFY_MAX_ROUNDS - 1 {
            return V_EXPIRE
        }
        return V_FALLBACK
    }

    /// 省电退避阈值：信号弱到这个程度就主动断开蓝牙，省得空耗。
    ///
    /// 必须**明显低于**用户设的解锁门限——否则「门限还没到就先断了」，
    /// 靠近判定永远不成立，用户把门限调低（比如 -90）反而彻底开不了锁。
    static func dropThreshold(_ unlockThr: Int) -> Int {
        return min(-88, unlockThr - 15)
    }
}


// ==========================================================================
//  SXKC/Core/Power.swift  ——  省电与重连退避
// ==========================================================================

/// 待机省电策略。全部是纯函数，方便脱机断言。
///
/// 三笔耗电账，别凭感觉优化：
/// 1. **网络轮询**（原来 60 秒一次）：每次都要唤醒射频、建 TCP、收发 JSON，
///    射频拖尾通常 5~15 秒。1 分钟一次 ≈ 一天 1400+ 次，这是真正的耗电大头。
/// 2. **蓝牙连接间隔**：常连状态下链路层按连接间隔收发空包。车机状态帧 3 秒才一帧，
///    放宽间隔完全不受影响。
/// 3. **连不上还死命重连**：人车分离时每 4 秒试一次等于让蓝牙控制器空转。
///
/// iOS 补充：CoreBluetooth 不允许自定义连接间隔，所以这里只管节拍与退避；
/// 真正的省电靠「后台不进轮询，只在 BLE 事件里跑一拍」。
enum Power {

    /// 断开状态下重连尝试的最小间隔（熄屏/锁屏）
    static let RECONNECT_MIN_SCREEN_OFF: Int64 = 30000
    /// 断开状态下重连尝试的最小间隔（亮屏/前台，用户可能就在车边）
    static let RECONNECT_MIN_SCREEN_ON: Int64 = 12000
    /// 重连退避上限
    static let RECONNECT_MAX_SCREEN_OFF: Int64 = 90000
    static let RECONNECT_MAX_SCREEN_ON: Int64 = 45000

    /// 重连最小间隔（App 已进后台）。
    ///
    /// 这一档看着比熄屏还慢，但它治的是另一个病：
    /// 开着「后台定位」时 App **不会被挂起**（定位回调一直在给执行时间），
    /// 于是人车分离一整夜，重连逻辑会一整夜真的跑起来 ——
    /// 按前台 12 秒算是一夜 7200 次 connect，按 60 秒算是 1440 次。
    ///
    /// 而且这 60 秒不牺牲可用性：真正能在后台把车机等回来的，是
    /// `CBCentralManager.connect()` 交出去的那次 **pending 连接**（由系统蓝牙栈持有，
    /// App 睡着也在等），我们定时重提只是兜底防止它因蓝牙重启而失效。
    static let RECONNECT_MIN_BACKGROUND: Int64 = 60000
    /// 后台上限。走到这里说明人车确实长期分离，5 分钟重提一次足够兜底。
    static let RECONNECT_MAX_BACKGROUND: Int64 = 300000

    /// 主循环节拍。
    ///
    /// 断开时没必要 1.5 秒醒一次——那时候真正决定效率的是重连退避，不是循环频率。
    /// 连着但在远处（信号弱于门限）放宽到 2.5 秒：走近的过程 2.5 秒足够捕捉到。
    static func tickMs(connected: Bool, near: Bool) -> Int64 {
        if !connected { return 8000 }
        return near ? 1500 : 2500
    }

    /// 网络轮询间隔。
    ///
    /// 关键判断：**蓝牙状态帧在流的时候，锁车状态本来就知道**（车机每 3 秒推一帧），
    /// 这时候再每分钟去服务器问一遍纯属浪费射频。所以有蓝牙就把网络降到 5~10 分钟，
    /// 只当兜底；没有蓝牙（人在外面）才用 3~5 分钟。
    static func pollMs(bleFresh: Bool, screenOn: Bool) -> Int64 {
        if bleFresh {
            return screenOn ? 300000 : 600000
        }
        return screenOn ? 180000 : 300000
    }

    /// 断线后隔多久再尝试连接。连续失败次数越多，退避越久（防止人车分离时长期空转）。
    /// 亮屏时明显更积极：用户拿起手机往往就是要用车。一旦连上就把失败计数清零。
    ///
    /// 三档优先级：**后台 > 熄屏 > 亮屏**。`background` 一定要由调用方传真实值，
    /// 写死成前台会让「开着后台定位过夜」变成整夜空转。
    static func reconnectDelayMs(fails: Int, screenOn: Bool, background: Bool = false) -> Int64 {
        let base: Int64
        let cap: Int64
        if background {
            base = RECONNECT_MIN_BACKGROUND
            cap = RECONNECT_MAX_BACKGROUND
        } else if screenOn {
            base = RECONNECT_MIN_SCREEN_ON
            cap = RECONNECT_MAX_SCREEN_ON
        } else {
            base = RECONNECT_MIN_SCREEN_OFF
            cap = RECONNECT_MAX_SCREEN_OFF
        }
        var d = base
        var i = 1
        while i < fails && d < cap {
            d *= 2
            i += 1
        }
        return min(d, cap)
    }

    /// 回前台时，隔多久才值得再向服务器要一次状态。
    ///
    /// 原来每次切回前台都发一次请求。用户反复切 App（看一眼、切出去回消息、
    /// 再切回来）时，这等于把网络轮询又加回来了。
    /// 蓝牙有新鲜状态帧的时候根本不缺这一下，只做一个很松的兜底；
    /// 没有蓝牙帧（人在外面）才需要勤一点。
    static func statusMinGapMs(bleFresh: Bool) -> Int64 {
        return bleFresh ? 60000 : 20000
    }

    /// 界面说明用：这个轮询间隔相当于一天请求多少次
    static func pollsPerDay(_ pollMs: Int64) -> Int {
        guard pollMs >= 1000 else { return 0 }
        return Int(86400000 / pollMs)
    }

    /// 一天省下来的请求次数（相对 60 秒一次的老逻辑），界面文案用
    static func savedPollsPerDay(_ pollMs: Int64) -> Int {
        return max(0, pollsPerDay(60000) - pollsPerDay(pollMs))
    }
}


// ==========================================================================
//  SXKC/Core/RunLog.swift  ——  运行日志存储
// ==========================================================================

/// 运行日志落盘。
///
/// iOS 的 App 被系统回收时不会有任何回调，界面里的日志全部丢失。
/// 自动模式出问题时（比如该开锁没开、该锁没锁），唯一能回溯的现场就是这份文件。
///
/// 1.68 起改为**长期保留、不设上限**：
/// - 按自然月追加写 `Documents/logs/run-YYYY-MM.log`；
/// - 不再滚动覆盖、不再按 512KB 截断 —— 过去的月份一直是全量，除非用户手动清空；
/// - 旧版的 `run.log` / `run.1.log` 首次写入前改名为 `run-old-1.log` / `run-old-2.log` 留在原地，
///   读取时排在最前面，不丢历史；
/// - 异步串行写，绝不阻塞 BLE 回调线程。
///
/// iOS 补充：Documents 目录在「文件」App 里可见（需 Info.plist 打开文件共享），
/// 用户可以把日志导出来，不需要连电脑。
final class RunLog {

    static let shared = RunLog()

    private let queue = DispatchQueue(label: "cn.sxkc.runlog", qos: .utility)

    private lazy var dir: URL = {
        let fm = FileManager.default
        let base = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let d = base.appendingPathComponent("logs", isDirectory: true)
        if !fm.fileExists(atPath: d.path) {
            try? fm.createDirectory(at: d, withIntermediateDirectories: true)
        }
        return d
    }()

    /// 旧版滚动文件（升级前的 run.log / run.1.log），首次写入前改名归档
    private lazy var legacyFile: URL = dir.appendingPathComponent("run.log")
    private lazy var legacyBak: URL = dir.appendingPathComponent("run.1.log")

    private lazy var monthFmt: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM"
        return f
    }()

    private lazy var ts: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM-dd HH:mm:ss"
        return f
    }()

    private init() {}

    /// 把旧的两个文件改名归档，之后只往月份文件里追加。
    private func migrateLegacyIfNeeded() {
        let fm = FileManager.default
        if fm.fileExists(atPath: legacyBak.path) {
            let dst = dir.appendingPathComponent("run-old-2.log")
            try? fm.removeItem(at: dst)
            try? fm.moveItem(at: legacyBak, to: dst)
        }
        if fm.fileExists(atPath: legacyFile.path) {
            let dst = dir.appendingPathComponent("run-old-1.log")
            try? fm.removeItem(at: dst)
            try? fm.moveItem(at: legacyFile, to: dst)
        }
    }

    /// 追加一行。任意线程可调用
    func write(_ line: String) {
        let now = Date()
        let text = ts.string(from: now) + "  " + line + "\n"
        let month = monthFmt.string(from: now)
        queue.async { [weak self] in
            guard let self = self else { return }
            self.migrateLegacyIfNeeded()
            guard let data = text.data(using: .utf8) else { return }
            let url = self.dir.appendingPathComponent("run-\(month).log")
            if let h = try? FileHandle(forWritingTo: url) {
                h.seekToEndOfFile()
                h.write(data)
                h.closeFile()
            } else {
                try? data.write(to: url, options: .atomic)
            }
        }
    }

    /// 读出全部日志（从旧到新）。长期保留，不再有 512KB 上限。
    ///
    /// 旧版遗留文件排最前，其后是 `run-YYYY-MM.log` 按文件名（即时间）升序；
    /// 每个月前插一行 `===== YYYY-MM =====`，日记解析时用它补全年份。
    func readAll() -> String {
        let fm = FileManager.default
        var out = ""
        // 升级后还没写过日志时，旧版 run.1.log / run.log 仍在原地；迁移完成后是 run-old-2 / run-old-1。
        // 两组都读一遍，先出现的排前面，保证刚升级完打开日记也能看到历史。
        for name in ["run-old-2.log", "run-old-1.log", "run.1.log", "run.log"] {
            let u = dir.appendingPathComponent(name)
            if let s = try? String(contentsOf: u, encoding: .utf8), !s.isEmpty {
                out += "===== 旧日志 \(name) =====\n"
                out += s.hasSuffix("\n") ? s : s + "\n"
            }
        }
        var months: [URL] = []
        if let all = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            months = all.filter {
                let n = $0.lastPathComponent
                return n.hasPrefix("run-") && n.hasSuffix(".log") && !n.hasPrefix("run-old-")
            }.sorted { $0.lastPathComponent < $1.lastPathComponent }
        }
        for u in months {
            if let s = try? String(contentsOf: u, encoding: .utf8), !s.isEmpty {
                let period = String(u.deletingPathExtension().lastPathComponent.dropFirst(4))
                out += "===== \(period) =====\n"
                out += s.hasSuffix("\n") ? s : s + "\n"
            }
        }
        return out.isEmpty ? "（还没有落盘日志）" : out
    }

    /// 清空：遗留文件与所有月份文件一起删（日记也会跟着清空）
    func clear() {
        queue.async { [weak self] in
            guard let self = self else { return }
            let fm = FileManager.default
            try? fm.removeItem(at: self.legacyFile)
            try? fm.removeItem(at: self.legacyBak)
            if let all = try? fm.contentsOfDirectory(at: self.dir, includingPropertiesForKeys: nil) {
                for u in all where u.lastPathComponent.hasPrefix("run-") && u.pathExtension == "log" {
                    try? fm.removeItem(at: u)
                }
            }
        }
    }
}


// ==========================================================================
//  SXKC/Core/Diary.swift  ——  使用日记：整理给 AI 的分析包
// ==========================================================================

/// 1.67：使用日记（给 AI 分析用的整理层）。
///
/// 不另存一份数据：`AutoEngine.log` 每次都会经 `RunLog` 落盘（一行
/// `MM-dd HH:mm:ss  内容`，按月归档 `run-YYYY-MM.log`，长期保留不设上限），
/// 日记只是把这些行按天分组、筛出关键事件，再由
/// `AutoEngine.diaryReport(span:)` 拼成一份可直接粘贴给 AI 的文本。
/// 不联网、不上传，只有用户点「复制」或「分享」时内容才离开手机。
enum Diary {

    /// 一条落盘日志拆出来的结构
    struct Entry: Identifiable {
        let id = UUID()
        let day: String     // "2026-12-26"（1.68 起带年份，长期保留跨年也不会混）
        let time: String    // "14:20:00"
        let text: String    // 正文（不带日期时间）
        let raw: String     // 原始整行
    }

    /// 按天分组后的一天
    struct Day: Identifiable {
        let day: String
        let entries: [Entry]
        var id: String { return day }
    }

    // MARK: 时间

    static func mmdd(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM-dd"
        return f.string(from: date)
    }

    /// "2026-12-26"
    static func ymd(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: date)
    }

    static func fileStamp(_ date: Date = Date()) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMdd_HHmmss"
        return f.string(from: date)
    }

    /// Unix 秒 → "12-26 14:20"（0 或负数给「—」）
    static func stamp(_ sec: Int64) -> String {
        guard sec > 0 else { return "—" }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM-dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(sec)))
    }

    /// Unix 秒 → "12-26 14:20:35"（含秒，供采样点导出保留秒级精度；0/负给「—」）
    static func stampSec(_ sec: Int64) -> String {
        guard sec > 0 else { return "—" }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM-dd HH:mm:ss"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(sec)))
    }

    /// 最近 N 天（含今天）的 "yyyy-MM-dd" 集合；N = 0 表示不限制
    static func recentDaySet(_ n: Int, now: Date = Date()) -> Set<String> {
        guard n > 0 else { return [] }
        var set = Set<String>()
        let cal = Calendar(identifier: .gregorian)
        for i in 0..<n {
            if let d = cal.date(byAdding: .day, value: -i, to: now) {
                set.insert(ymd(d))
            }
        }
        return set
    }

    /// 列表标题：今年的写 "12-26 · 今天"，往年写成完整日期 "2025-12-26"
    static func dayTitle(_ day: String) -> String {
        let today = ymd(Date())
        let yesterday = ymd(Date().addingTimeInterval(-86400))
        let short = day.count >= 10 ? String(day.suffix(5)) : day
        if day == today { return short + " · 今天" }
        if day == yesterday { return short + " · 昨天" }
        if day.hasPrefix(String(today.prefix(4))) { return short }
        return day
    }

    /// 分析包标题用：今年的只写 MM-dd，往年保留年份
    static func dayShort(_ day: String) -> String {
        let thisYear = String(ymd(Date()).prefix(4))
        if day.hasPrefix(thisYear + "-") && day.count >= 10 {
            return String(day.suffix(5))
        }
        return day
    }

    static func spanTitle(_ n: Int) -> String {
        switch n {
        case 1: return "今天"
        case 3: return "近 3 天"
        case 7: return "近 7 天"
        case 30: return "近 30 天"
        default: return "全部"
        }
    }

    // MARK: 解析

    private static func isDigit(_ b: UInt8) -> Bool {
        return b >= 48 && b <= 57
    }

    /// 把 `RunLog.readAll()` 的文本拆成条目。
    ///
    /// 落盘格式：
    /// - 月份头：`===== 2026-12 =====`（或旧日志的 `===== 旧日志 run-old-1.log =====`）
    /// - 条目：`12-26 14:20:00  14:20:00 ▶ 手动刷新…`
    ///   （外层 `MM-dd HH:mm:ss` 是 RunLog 加的，内层 `HH:mm:ss` 是 log 带的）
    ///
    /// 1.68 起 day 带年份：优先用当前月份头；没有月份头的旧日志按当前日期倒推
    /// （月份比现在大 → 算去年）。按字节扫描，长期积累几十万行也不会太慢。
    static func parse(_ rawText: String) -> [Entry] {
        var out: [Entry] = []
        let now = Date()
        let cal = Calendar(identifier: .gregorian)
        let nowYear = cal.component(.year, from: now)
        let nowMonth = cal.component(.month, from: now)
        var curYM: String? = nil

        for raw in rawText.split(separator: "\n", omittingEmptySubsequences: true) {
            let b = Array(raw.utf8)
            // 分段头 ===== ...
            if b.count >= 3 && b[0] == 61 && b[1] == 61 && b[2] == 61 {
                var i = 0
                while i < b.count && b[i] == 61 { i += 1 }
                while i < b.count && b[i] == 32 { i += 1 }
                if i + 7 <= b.count,
                   isDigit(b[i]), isDigit(b[i + 1]), isDigit(b[i + 2]), isDigit(b[i + 3]),
                   b[i + 4] == 45, isDigit(b[i + 5]), isDigit(b[i + 6]) {
                    // 必须是 "YYYY-MM" 之后紧跟空格或 '='（排除 "旧日志 run-..."）
                    if i + 7 == b.count || b[i + 7] == 32 || b[i + 7] == 61 {
                        curYM = String(decoding: b[i..<(i + 7)], as: UTF8.self)
                        continue
                    }
                }
                curYM = nil
                continue
            }
            // "MM-DD HH:mm:ss"
            guard b.count >= 14,
                  isDigit(b[0]), isDigit(b[1]), b[2] == 45,
                  isDigit(b[3]), isDigit(b[4]), b[5] == 32,
                  isDigit(b[6]), isDigit(b[7]), b[8] == 58,
                  isDigit(b[9]), isDigit(b[10]), b[11] == 58,
                  isDigit(b[12]), isDigit(b[13]) else { continue }
            let mmdd = String(decoding: b[0..<5], as: UTF8.self)
            let time = String(decoding: b[6..<14], as: UTF8.self)
            let ym: String
            if let c = curYM {
                ym = c
            } else {
                let mm = Int(mmdd.prefix(2)) ?? nowMonth
                let yy = mm > nowMonth ? nowYear - 1 : nowYear
                ym = String(format: "%04d-%02d", yy, mm)
            }
            let day = ym + "-" + mmdd
            var i = 14
            while i < b.count && b[i] == 32 { i += 1 }
            // 跳过内层的 HH:mm:ss（写日志时带的那一个）
            if i + 8 <= b.count,
               isDigit(b[i]), isDigit(b[i + 1]), b[i + 2] == 58,
               isDigit(b[i + 3]), isDigit(b[i + 4]), b[i + 5] == 58,
               isDigit(b[i + 6]), isDigit(b[i + 7]) {
                i += 8
                while i < b.count && b[i] == 32 { i += 1 }
            }
            guard i < b.count else { continue }
            let text = String(decoding: b[i...], as: UTF8.self)
            if text.isEmpty { continue }
            out.append(Entry(day: day, time: time, text: text, raw: String(raw)))
        }
        return out
    }

    // MARK: 关键事件

    /// 值得进「关键事件」的行。宁可稍宽，也别漏掉自动开锁/锁车失败这种现场。
    static func isEvent(_ s: String) -> Bool {
        let keys = ["✓", "✗", "⚠", "▶", "◇", "状态变化", "自动锁车", "自动开锁", "连上即开",
                    "罚站", "超时", "失败", "成功", "锁车", "开锁", "启动", "熄火",
                    "已连接", "断开", "车门", "刷新", "登录", "退出登录", "围栏", "洗车", "代客"]
        for k in keys where s.contains(k) { return true }
        return false
    }

    /// 分组。最新的一天排在前面；`recentDays > 0` 时只保留最近 N 个自然日内的条目。
    static func days(from entries: [Entry], eventsOnly: Bool, recentDays: Int,
                     now: Date = Date()) -> [Day] {
        let allow = recentDaySet(recentDays, now: now)
        var order: [String] = []
        var bucket: [String: [Entry]] = [:]
        for e in entries {
            if eventsOnly && !isEvent(e.text) { continue }
            if recentDays > 0 && !allow.contains(e.day) { continue }
            if bucket[e.day] == nil {
                bucket[e.day] = []
                order.append(e.day)
            }
            bucket[e.day]?.append(e)
        }
        // 落盘顺序就是时间顺序（旧文件在前、新文件在后），倒序让最新的一天在最上面
        return order.reversed().map { d in Day(day: d, entries: bucket[d] ?? []) }
    }

    // MARK: 报告

    /// 生成给 AI 的分析包。`header` 由 AutoEngine 提供（版本、设备、车况快照、设置）。
    static func report(header: String, rawText: String, recentDays: Int, rawTail: Int) -> String {
        let all = parse(rawText)
        let evDays = days(from: all, eventsOnly: true, recentDays: recentDays)
        let evCount = evDays.reduce(0) { $0 + $1.entries.count }
        var out = header
        if !out.hasSuffix("\n") { out += "\n" }
        let allDays = Set(all.map { $0.day }).count
        out += "\n════ 使用日记 · 关键事件（\(spanTitle(recentDays))，共 \(evCount) 条）════\n"
        if recentDays == 0 && allDays > 0 {
            out += "（长期保留：共 \(allDays) 天记录，无时间上限）\n"
        }
        if evDays.isEmpty {
            out += "（\(spanTitle(recentDays))还没有记录）\n"
        } else {
            for d in evDays {
                out += "▼ \(dayShort(d.day))（\(d.entries.count) 条）\n"
                for e in d.entries {
                    out += "\(e.time)  \(e.text)\n"
                }
            }
        }
        let tail = rawTail > 0 ? Array(all.suffix(rawTail)) : []
        out += "\n════ 原始运行日志（最近 \(tail.count) 行，落盘共 \(all.count) 行）════\n"
        if tail.isEmpty {
            out += "（还没有落盘日志）\n"
        } else {
            for e in tail {
                out += "\(dayShort(e.day)) \(e.time)  \(e.text)\n"
            }
        }
        out += "\n（说明：时间均为手机本地时间；日志里「▶」是人工或自动动作开始，「✓ / ✗」是结果，「⚠」是提醒；日志按月归档、长期保存。）\n"
        return out
    }

    /// 写到临时目录，给系统分享面板用；返回 nil 表示失败。
    static func writeTemp(_ text: String) -> URL? {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("五菱控车_使用日记_\(fileStamp()).txt")
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch {
            return nil
        }
    }

    /// 2.53：写 CSV 临时文件（能耗导出用），后缀 .csv 便于表格软件识别；返回 nil 表示失败。
    static func writeTempCSV(_ text: String) -> URL? {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("五菱控车_能耗导出_\(fileStamp()).csv")
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch {
            return nil
        }
    }
}


// ==========================================================================
//  SXKC/Core/Stats.swift  ——  罚站率统计
// ==========================================================================

/// 「罚站率」统计。对应 Android 的 `Stats.java`。
///
/// 行业里衡量数字钥匙好坏只有一个数字：走到车前，多久能开。UWB 约 1% 失败，
/// 纯蓝牙约 10%，头部厂商号称 99.5% 一次成功。没有这个数字，所有门限调整都是凭感觉。
///
/// 口径刻意简单：
/// - **一次成功**：第一次下发就成功，且耗时 ≤ 3 秒；
/// - **慢**：成功了但超过 3 秒 —— 人已经在车门前站着了，这就是罚站；
/// - **失败**：两条通道都没成。
///
/// 罚站率 =（慢 + 失败）/ 总次数。
enum Stats {

    private static let kUN = "st_u_n"
    private static let kUOK = "st_u_ok"
    private static let kUSlow = "st_u_slow"
    private static let kUBle = "st_u_ble"
    private static let kUNet = "st_u_net"
    private static let kURace = "st_u_race"
    private static let kUMs = "st_u_ms"
    private static let kUMsn = "st_u_msn"
    private static let kULat = "st_u_lat"
    private static let kLN = "st_l_n"
    private static let kLOK = "st_l_ok"
    private static let kLast = "st_last"
    /// 最近几次失败的原因（1.53）。
    ///
    /// 只记成功率不够用：「失败 16 次」这个数字没法区分「蓝牙连不上」「网络限频」
    /// 「车机没应答」—— 而这三者的修法完全不同。把最近 3 条原因留在卡片上，
    /// 下次看一眼就知道该动哪一段，不用再靠猜。
    private static let kFailWhy = "st_fail_why"

    /// 超过这个耗时就算「罚站」
    static let slowMs: Int64 = 3000
    /// 保留多少个耗时样本用来算 P95
    private static let keep = 40

    private static var d: UserDefaults { UserDefaults.standard }

    /// 记一次开锁结果。
    /// - Parameters:
    ///   - ch: `Logic.CH_BLE` / `Logic.CH_NET`；没成功传 0
    ///   - ms: 从下发到确认成功（或放弃）的耗时
    ///   - ok: 最终是否开成
    ///   - raced: 这一笔是不是双通道竞速
    static func unlockResult(ch: Int, ms: Int64, ok: Bool, raced: Bool) {
        let n = d.integer(forKey: kUN) + 1
        d.set(n, forKey: kUN)
        if ok {
            d.set(d.integer(forKey: kUOK) + 1, forKey: kUOK)
            if ms > slowMs {
                d.set(d.integer(forKey: kUSlow) + 1, forKey: kUSlow)
            }
            if ch == Logic.CH_BLE {
                d.set(d.integer(forKey: kUBle) + 1, forKey: kUBle)
            } else if ch == Logic.CH_NET {
                d.set(d.integer(forKey: kUNet) + 1, forKey: kUNet)
            }
            if raced {
                d.set(d.integer(forKey: kURace) + 1, forKey: kURace)
            }
            d.set(d.double(forKey: kUMs) + Double(max(0, ms)), forKey: kUMs)
            d.set(d.integer(forKey: kUMsn) + 1, forKey: kUMsn)
            d.set(pushLat(ms), forKey: kULat)
        }
        d.set((ok ? "✓ 开锁 " : "✗ 开锁失败 ") + (ms > 0 ? String(format: "%.1f 秒", Double(ms) / 1000.0) : ""),
              forKey: kLast)
    }

    /// 记一次锁车结果（只关心成功率，锁车慢一点人不难受）
    static func lockResult(ok: Bool) {
        d.set(d.integer(forKey: kLN) + 1, forKey: kLN)
        if ok {
            d.set(d.integer(forKey: kLOK) + 1, forKey: kLOK)
        }
    }

    /// 记一条失败原因。保留最近 3 条，新的在前。
    static func noteFail(_ why: String) {
        var list = (d.string(forKey: kFailWhy) ?? "")
            .components(separatedBy: "｜")
            .filter { !$0.isEmpty }
        list.insert(why, at: 0)
        while list.count > 3 { list.removeLast() }
        d.set(list.joined(separator: "｜"), forKey: kFailWhy)
    }

    /// 给人看的一段摘要
    static func summary() -> String {
        let n = d.integer(forKey: kUN)
        if n == 0 {
            return "还没有开锁记录。用几天后再来看这个数字。"
        }
        let ok = d.integer(forKey: kUOK)
        let slow = d.integer(forKey: kUSlow)
        let bled = d.integer(forKey: kUBle)
        let neted = d.integer(forKey: kUNet)
        let raced = d.integer(forKey: kURace)
        let sum = d.double(forKey: kUMs)
        let msn = d.integer(forKey: kUMsn)
        let stuck = (n - ok) + slow

        var s = "开锁 \(n) 次 · 一次成功 \(ok)（\(pct(ok, n))%）"
        if msn > 0 {
            s += " · 均 \(one(sum / Double(msn) / 1000.0)) 秒"
        }
        let p95 = percentile(95)
        if p95 > 0 {
            s += " · P95 \(one(Double(p95) / 1000.0)) 秒"
        }
        s += "\n罚站 \(stuck) 次 · 罚站率 \(pct(stuck, n))%（慢 \(slow) / 失败 \(n - ok)）"
        s += "\n通道：蓝牙 \(bled) · 网络 \(neted)"
        if raced > 0 {
            s += " · 竞速 \(raced)"
        }
        let ln = d.integer(forKey: kLN)
        if ln > 0 {
            s += "\n锁车 \(ln) 次 · 成功 \(d.integer(forKey: kLOK))（\(pct(d.integer(forKey: kLOK), ln))%）"
        }
        let last = d.string(forKey: kLast) ?? ""
        if !last.isEmpty {
            s += "\n最近：\(last)"
        }
        let fw = d.string(forKey: kFailWhy) ?? ""
        if !fw.isEmpty {
            s += "\n最近失败：\(fw)"
        }
        return s
    }

    static func reset() {
        for k in [kUN, kUOK, kUSlow, kUBle, kUNet, kURace, kUMs, kUMsn, kULat,
                  kLN, kLOK, kLast, kFailWhy] {
            d.removeObject(forKey: k)
        }
    }

    // MARK: - 内部

    private static func pushLat(_ ms: Int64) -> String {
        var list = (d.string(forKey: kULat) ?? "")
            .split(separator: ",")
            .compactMap { Int64($0) }
        list.append(ms)
        while list.count > keep {
            list.removeFirst()
        }
        return list.map(String.init).joined(separator: ",")
    }

    private static func percentile(_ p: Int) -> Int64 {
        let list = (d.string(forKey: kULat) ?? "")
            .split(separator: ",")
            .compactMap { Int64($0) }
            .sorted()
        if list.count < 3 { return 0 }
        var idx = Int(ceil(Double(list.count) * Double(p) / 100.0)) - 1
        if idx < 0 { idx = 0 }
        if idx >= list.count { idx = list.count - 1 }
        return list[idx]
    }

    private static func pct(_ a: Int, _ b: Int) -> String {
        if b <= 0 { return "0" }
        return one(Double(a) * 100.0 / Double(b))
    }

    private static func one(_ v: Double) -> String {
        return String(format: "%.1f", v)
    }
}


// ==========================================================================
//  SXKC/Core/Store.swift  ——  本地存储
// ==========================================================================

/// 本地配置。密码只存 SHA1，不存明文。
///
/// 对应 Android 版 Store.java（SharedPreferences → UserDefaults）。
enum StoreKey {
    static let user = "user"
    static let passhash = "passhash"
    static let tid = "tid"
    static let btkey = "btkey"
    static let devname = "devname"
    static let expire = "expire"
    static let autoOn = "auto_on"
    static let autoUnlock = "auto_unlock"
    static let autoLock = "auto_lock"
    static let thr = "rssi_threshold"
    static let away = "away_seconds"
    /// 蓝牙锁车的信号门限
    static let bleLock = "ble_lock_thr"
    /// iOS 专用：已配对车机的 CBPeripheral.identifier（iOS 拿不到 MAC，只能存这个）
    static let peripheralId = "peripheral_id"
    /// iOS 专用：车机蓝牙名，仅用于日志与识别提示（不参与匹配）
    static let peripheralName = "peripheral_name"

    // MARK: 定位（1.14 起）

    /// 定位判距总开关。关掉就完全回到蓝牙 RSSI 判据
    static let geoOn = "geo_on"
    /// 是否申请后台持续定位（false = 只在 App 前台时定位）
    static let locBg = "loc_bg"
    /// 靠近门限（米）
    static let geoNearM = "geo_near_m"
    /// 离开门限（米）
    static let geoFarM = "geo_far_m"
    /// 地理围栏降耗：离车很远时降到粗档
    static let fenceOn = "fence_on"
    /// 双通道竞速：蓝牙与网络同时下发
    static let raceOn = "race_on"
    static let connectUnlock = "connect_unlock"
    /// 指令通道模式（1.26）：0 智能 / 1 仅蓝牙 / 2 仅网络
    static let chMode = "ch_mode"
    /// 洗车 / 代客模式截止时刻（毫秒）
    static let washUntil = "wash_until"
    /// 自动动作的通知与震动
    static let notifyOn = "notify_on"
    /// 门没关严不落锁（门位未确认前恒不生效）
    static let doorGuard = "door_guard"
    /// 自动刷新车辆状态（1.30）：前台每 60 秒查一次，进后台自动停
    static let autoRefresh = "auto_refresh"
    /// 1.32：高德 Web 服务 key，只用来把经纬度翻成地名
    static let amapKey = "amap_key"
    /// 1.36：坐标校正（WGS-84 → GCJ-02）。默认开。
    /// 车机给的是 GPS 原始坐标，地图要的是火星坐标，不转就差几百米。
    static let coordFix = "coord_fix"
    /// 1.46：状态长连接。复用一条 TCP + 一次登录，每 15 秒读一次状态。
    /// 实测单次往返 0.03 秒（新建连接要 0.2~0.4 秒且每次都要重登），默认开。
    static let liveLink = "live_link"
    /// 1.55：车辆自己上锁后，是否允许自动再开一次。
    /// 关掉 = 车自锁后一律不开，必须拉门或点 App。这是「站车边反复开关」的物理保险。
    static let selfUnlock = "self_unlock"
    /// 1.55：自锁后等多久才判要不要开（秒，1~10）
    static let selfUnlockSec = "self_unlock_sec"
    /// 1.59：皮肤（system / light / dark），见 ThemeMode
    static let theme = "theme_mode"

    // MARK: 1.84 菱菱邦（52Car 渠道）第二账号
    // 只放 Token 与 VIN，和 A 账号（tid/btkey/passhash）完全分开；
    // A 账号退出登录（logout）不会清这两个键。

    /// 菱菱邦 Access Token（账号密码登录自动拿到，或手动粘贴）
    static let llbToken = "llb_token"
    /// 车辆 VIN（queryDefaultCarStatus 返回后顺手存下，预约充电要用）
    static let llbVin = "llb_vin"
    /// 1.87：B 账号登录用的手机号（只记手机号；密码在 Keychain，不在 UserDefaults）
    static let llbMobile = "llb_mobile"

    // MARK: 1.93 B 账号会话续期 / 充电通知 / 能耗日记

    /// 登录接口返回的 refresh_token（90 天有效；1.91 起存下来，主要作凭证与诊断）
    static let llbRefresh = "llb_refresh"
    /// Token 过期时刻（秒级时间戳，来自 expires_in）
    static let llbTokenExpire = "llb_token_expire"
    /// 使用日记里「昨日/总里程」上次写入的日期（yyyy-MM-dd，每天一条）
    static let llbDiaryDay = "llb_diary_day"
    /// 今日能耗统计：日期 / 行驶公里 / 消耗度数 / 上次锚点（里程、剩余度数）
    static let llbEcoDay = "llb_eco_day"
    static let llbEcoKm = "llb_eco_km"
    static let llbEcoKwh = "llb_eco_kwh"
    /// 2.58：今日「行驶耗电」（车在动时的电量降幅，度）—— 百公里电耗只用它算
    static let llbEcoDriveKwh = "llb_eco_drive_kwh"
    /// 2.58：今日「怠速耗电」（车没动但上电/在原地时的电量降幅，度）—— 单独统计
    static let llbEcoIdleKwh = "llb_eco_idle_kwh"
    /// 2.64：今日「驻车耗电」（车熄火停放没上电时的电量变化，度）—— 不算怠速，单独一本账
    static let llbEcoParkKwh = "llb_eco_park_kwh"
    /// 2.58：上次能耗统计的采样时刻（秒级时间戳字符串），给「怠速瞬时功耗积分」算间隔用
    static let llbEcoLastTs = "llb_eco_last_ts"
    /// 2.60：今日起点总里程读数（公里）—— 今天第一帧读到的总里程，
    /// 今日行驶里程统一 = 今日最新总里程 − 它（纯总里程差口径）。
    static let llbEcoStartMile = "llb_eco_start_mile"
    static let llbEcoLastMile = "llb_eco_last_mile"
    static let llbEcoLastKwh = "llb_eco_last_kwh"
    /// 上次看到的充电状态："1" 充电中 / "0" 未充电 / "" 还没见过（用来判开始/结束）
    static let llbLastCharging = "llb_last_charging"
    /// 本次充电已经提醒过的电量里程碑（0 / 80 / 91 / 100）
    static let llbChargeMilestone = "llb_charge_milestone"

    // MARK: 2.33 每日能耗历史（里程 / 耗电 / 充电度数，永久保留）

    /// 每日能耗历史记录（JSON 数组，永久保留，不设上限）
    static let energyHistory = "energy_history"
    /// 本次充电开始时的剩余度数锚点（kWh 字符串），未在充电时为空
    static let energyChargeStartKwh = "energy_charge_start_kwh"
    /// 当日已充入度数累计（kWh 字符串，跨天由日期键 energyChargeDay 判定重置）
    static let energyChargeDay = "energy_charge_day"
    static let energyChargeDayKwh = "energy_charge_day_kwh"
    /// 2.34：当日充电费用累计（元，字符串，跨天由日期键 energyChargeDay 判定重置）
    static let energyChargeDayCost = "energy_charge_day_cost"
    /// 2.35：充电记录（每次充电一条，JSON 数组，永久保留）
    static let chargeRecords = "charge_records"
    /// 2.55：充电电价（元/度，字符串）。用于「每充一次电，费用 = 充入度数 × 电价」自动算。
    /// 2.61：默认种子改为 0.65 —— 按实车数据：20.7 度 ≈ 13.455 元（13.455 ÷ 20.7 = 0.65）。
    static let electricPrice = "electric_price"
    /// 2.44：B 账号总里程表每日快照（yyyy-MM-dd → 当天总里程读数，JSON 数组，永久保留）。
    /// 用于「里程看 B」：历史轨迹页某天的里程 = 相邻两天快照的差值。
    static let mileageSnapshots = "mileage_snapshots"
    /// 2.48：小时级能耗采样点（时间戳 + 剩余度数 + 总里程，JSON 数组）。
    /// 用于「自定义时段」查询——按天归档丢掉了小时维度，这里另存一份原始读数序列，
    /// 节流（约 10 分钟一条）防膨胀，永久保留但可被清理逻辑截断。
    static let energySamples = "energy_samples"
    /// 2.50：车辆保养记录（每次保养一条，JSON 数组，永久保留）
    static let maintenanceRecords = "maintenance_records"

    // MARK: 1.96 菱菱邦（B 账号）多账号槽位：账号一~账号四

    /// 槽位列表（JSON：id / 备注名 / 手机号）。密码不在这里，只存 Keychain（`Keychain.slotPasswordKey(id)`）
    static let llbSlots = "llb_slots"
    /// 当前正在用的槽位 id（0 = 没有对应槽位，手动登录的）
    static let llbActiveSlot = "llb_active_slot"

    // MARK: 2.11 车辆信息本地缓存（冷启动先显示旧数据，避免「读取中」闪烁）

    /// 车辆信息卡（LLBStatus）的 JSON 缓存
    static let llbStatusCache = "llb_status_cache"
    /// 预约充电（LLBReserve）的 JSON 缓存
    static let llbReserveCache = "llb_reserve_cache"
    /// 缓存写入时刻（秒级时间戳），用来显示「上次数据 · 已缓存 xx」
    static let llbCacheAt = "llb_cache_at"

    // MARK: 2.12 A 账号车况本地缓存（冷启动直接显示上次锁态 / 车机在线 / 车况，避免「未锁车→已锁车」闪变）

    /// A 账号车况快照缓存（JSON：Car + armed + armedKnown + vehStateText）
    static let aCarStateCache = "a_car_state_cache"
}

/// 1.96：菱菱邦账号槽（账号一 / 二 / 三 / 四）
struct LLBSlot: Codable, Identifiable, Equatable {
    var id: Int
    /// 备注名（如「A车」「B车」），可空
    var name: String
    /// 菱菱邦登录手机号
    var mobile: String

    var displayName: String {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return n.isEmpty ? "账号\(LLBSlot.cn(id))" : "账号\(LLBSlot.cn(id)) · \(n)"
    }

    /// 1 → 一，2 → 二 …（超出范围就显示数字）
    static func cn(_ id: Int) -> String {
        let map = ["零", "一", "二", "三", "四", "五", "六", "七", "八", "九"]
        return (id >= 0 && id < map.count) ? map[id] : "\(id)"
    }
}

/// 1.33：内置的高德 Web 服务 key。用户不需要填，开箱就能显示地名。
/// 万一以后要换，在设置卡最底下连点版本号两下（长按）会展开输入框，
/// 填了就以填的为准，清空就退回这个默认值。
let kDefaultAmapKey = "f5f737c3a5928dd41f62c81221e04026"

final class Store {

    static let shared = Store()

    private let d: UserDefaults

    init() {
        d = UserDefaults.standard
    }

    func str(_ k: String, _ def: String = "") -> String {
        return d.string(forKey: k) ?? def
    }

    func put(_ k: String, _ v: String) {
        d.set(v, forKey: k)
    }

    func num(_ k: String, _ def: Int) -> Int {
        if d.object(forKey: k) == nil { return def }
        return d.integer(forKey: k)
    }

    func putNum(_ k: String, _ v: Int) {
        d.set(v, forKey: k)
    }

    func flag(_ k: String, _ def: Bool) -> Bool {
        if d.object(forKey: k) == nil { return def }
        return d.bool(forKey: k)
    }

    func putFlag(_ k: String, _ v: Bool) {
        d.set(v, forKey: k)
    }

    func lng(_ k: String, _ def: Int64) -> Int64 {
        if d.object(forKey: k) == nil { return def }
        return Int64(d.double(forKey: k))
    }

    func putLng(_ k: String, _ v: Int64) {
        d.set(Double(v), forKey: k)
    }

    /// 1.33：高德 key 的实际取值。用户填过就用填的，没填过（或清空了）用内置的。
    ///
    /// 统一从这里取，免得 resolvePlace 和设置界面各自判断一遍、结果不一致。
    var amapKey: String {
        let custom = str(StoreKey.amapKey).trimmingCharacters(in: .whitespacesAndNewlines)
        return custom.isEmpty ? kDefaultAmapKey : custom
    }

    /// 是否用了内置 key（设置界面要靠它显示「已内置 / 已自定义」）
    var amapKeyIsBuiltin: Bool {
        return str(StoreKey.amapKey).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// 2.55：充电电价（元/度）。没设置过时返回默认 0.65（2.61 按实车 13.455 元 / 20.7 度）。
    var electricPrice: Double {
        let s = str(StoreKey.electricPrice).trimmingCharacters(in: .whitespacesAndNewlines)
        if let v = Double(s), v > 0 { return v }
        return 0.65
    }

    func saveElectricPrice(_ v: Double) {
        put(StoreKey.electricPrice, String(format: "%.2f", max(0.01, v)))
    }

    func saveSession(tid: String, btkey: String, devName: String, expire: Int64) {
        put(StoreKey.tid, tid)
        put(StoreKey.btkey, btkey)
        put(StoreKey.devname, devName)
        putLng(StoreKey.expire, expire)
    }

    /// 退出登录（换账号）。
    ///
    /// 清掉：密码摘要、tid、btkey、车名、有效期、自动模式。
    ///
    /// **刻意保留 `user`**：只用来给登录页预填手机号。自动进主界面的条件是
    /// 「账号 + 密码摘要 + tid 三者都有」，摘要清掉了就进不去。
    ///
    /// **绝不默认清 `peripheralId`**：iOS 拿不到车机 MAC，只认系统分配的 identifier；
    /// 车机平时又不广播，清掉之后很可能再也扫不回来（不像 Android 还能按 MAC 重连）。
    /// 所以这里只在 `forgetDevice == true` 时删，界面上默认不提供这个选项。
    func logout(forgetDevice: Bool = false) {
        for k in [StoreKey.passhash, StoreKey.tid, StoreKey.btkey,
                  StoreKey.devname, StoreKey.expire] {
            d.removeObject(forKey: k)
        }
        if forgetDevice {
            d.removeObject(forKey: StoreKey.peripheralId)
            d.removeObject(forKey: StoreKey.peripheralName)
        }
        putFlag(StoreKey.autoOn, false)
    }

    // MARK: - 带默认值的常用项

    var thr: Int {
        get { return num(StoreKey.thr, -72) }
        set { putNum(StoreKey.thr, newValue) }
    }

    var awaySeconds: Int {
        get { return num(StoreKey.away, 30) }
        set { putNum(StoreKey.away, newValue) }
    }

    var bleLockThr: Int {
        get { return num(StoreKey.bleLock, -90) }
        set { putNum(StoreKey.bleLock, newValue) }
    }

    var autoOn: Bool {
        get { return flag(StoreKey.autoOn, false) }
        set { putFlag(StoreKey.autoOn, newValue) }
    }

    var autoUnlock: Bool {
        get { return flag(StoreKey.autoUnlock, true) }
        set { putFlag(StoreKey.autoUnlock, newValue) }
    }

    var autoLock: Bool {
        get { return flag(StoreKey.autoLock, true) }
        set { putFlag(StoreKey.autoLock, newValue) }
    }

    var cfg: Logic.Cfg {
        var c = Logic.Cfg()
        c.autoUnlock = autoUnlock
        c.autoLock = autoLock
        c.thr = thr
        c.awayMs = Int64(awaySeconds) * 1000
        c.bleThr = bleLockThr
        c.selfUnlock = selfUnlockOn
        c.flipWaitMs = Int64(max(1, min(10, selfUnlockSec))) * 1000
        return c
    }

    /// 1.55：车辆自己上锁后，是否允许自动再开一次。
    ///
    /// 默认开。关掉它就等于把「锁—开—锁—开」这条环从根上摘掉：
    /// 车自己锁上之后，App 一律不再自动开，只能拉门或点按钮。
    var selfUnlockOn: Bool {
        get { return flag(StoreKey.selfUnlock, true) }
        set { putFlag(StoreKey.selfUnlock, newValue) }
    }

    /// 1.55：自锁后等多久才判要不要开（秒）。默认 2，界面可调 1~10。
    var selfUnlockSec: Int {
        get { return num(StoreKey.selfUnlockSec, 2) }
        set { putNum(StoreKey.selfUnlockSec, newValue) }
    }

    // MARK: - 定位

    /// 定位判距总开关 —— **1.50 起恒为关**。
    ///
    /// 「走远锁车（GPS 100 米）」这个功能已经删除：实测它带来的麻烦远大于收益 ——
    /// 城区的 GPS 漂移会把「在车边」算成「走远了」，而车机停车后 183 秒才上报一次，
    /// 拿不到新鲜锁态就反复重发，于是变成「一直在锁」。
    ///
    /// 现在离开判定只有一条：**蓝牙断开 + 离开够久（`awaySeconds`，默认 30 秒）**。
    /// 蓝牙断开本身就是「人走了」最直接的证据，不飘、不耗电、不吃后台定位权限。
    ///
    /// 键还留着只为兼容旧存档：读永远返回 false，写进去也没有任何代码会消费它。
    var geoOn: Bool {
        get { return false }
        set { putFlag(StoreKey.geoOn, false) }
    }

    /// 后台持续定位。默认**关**：先按省电跑，用户需要锁屏也生效时自己打开。
    var locBg: Bool {
        get { return flag(StoreKey.locBg, false) }
        set { putFlag(StoreKey.locBg, newValue) }
    }

    /// 靠近门限（米）。实车上 GPS 抖 3~5 米很常见，默认 10 米，
    /// 觉得「走到车边要等一下才开」就调到 12~15。
    var geoNearM: Double {
        get {
            let v = d.object(forKey: StoreKey.geoNearM) as? Double ?? 10
            return v < 3 ? 10 : v
        }
        set { d.set(newValue, forKey: StoreKey.geoNearM) }
    }

    /// 走远锁车的距离门限（米）。
    ///
    /// 1.25 起默认 100：锁车条件是「蓝牙断联 **且** 定位在这个距离之外」，
    /// 30 米时城区 GPS 的 ±50 米误差会把「在车边」也算成「走远了」。
    /// 真正生效的值还要过一道 `Logic.farLockM()`，低于 100 一律按 100 算。
    var geoFarM: Double {
        get {
            let v = d.object(forKey: StoreKey.geoFarM) as? Double ?? 100
            if v <= geoNearM { return geoNearM * 2 }
            return v
        }
        set { d.set(newValue, forKey: StoreKey.geoFarM) }
    }

    var geoCfg: Geo.Cfg {
        var c = Geo.Cfg()
        c.enabled = geoOn
        c.autoUnlock = autoUnlock
        c.autoLock = autoLock
        c.inM = geoNearM
        c.outM = geoFarM
        c.awayMs = Int64(awaySeconds) * 1000
        c.unlockCooldownMs = 60_000
        c.lockCooldownMs = 60_000
        return c
    }

    /// 围栏降耗。默认**开**：精度只在需要时花钱。
    var fenceOn: Bool {
        get { return flag(StoreKey.fenceOn, true) }
        set { putFlag(StoreKey.fenceOn, newValue) }
    }

    /// 双通道竞速。默认**开**：两条都是幂等指令，并发没有副作用。
    var raceOn: Bool {
        get { return flag(StoreKey.raceOn, true) }
        set { putFlag(StoreKey.raceOn, newValue) }
    }

    /// 连上即开（1.28）。默认**开**。
    ///
    /// 开着：蓝牙一建立连接就下发开锁，不等 RSSI 收敛、不等车机状态帧。
    /// 这是治「罚站」最有效的一条，代价是蓝牙穿墙 —— 车在楼下、人在楼上，
    /// 只要链路重连过一次，车就会被解开。所以留了「首个读数弱于 -85 就不开」的止损。
    /// 觉得不安全的人可以关掉它，回到 RSSI 判据。
    var connectUnlock: Bool {
        get { return flag(StoreKey.connectUnlock, true) }
        set { putFlag(StoreKey.connectUnlock, newValue) }
    }

    /// 自动刷新车辆状态（1.30）。默认开。
    ///
    /// 只在**前台**跑：iOS 进后台后 Timer 必被挂起，写「后台也刷新」是骗人的。
    /// 蓝牙连着时状态帧 3 秒一帧，本身就在刷新，这条会跳过、不额外发网络请求。
    /// 1.46 状态长连接开关
    var liveLink: Bool {
        get { return flag(StoreKey.liveLink, true) }
        set { putFlag(StoreKey.liveLink, newValue) }
    }

    var autoRefresh: Bool {
        get { return flag(StoreKey.autoRefresh, true) }
        set { putFlag(StoreKey.autoRefresh, newValue) }
    }

    /// 指令通道模式（1.26）。默认智能：蓝牙优先，够不着转网络。
    ///
    /// 用户明确要求能自己选：「纯蓝牙使用」「网络和蓝牙自由选择、也能一起共用」。
    /// 这个值只影响**指令下发**，不影响判定 —— 车锁状态、门位只能从蓝牙状态帧读，
    /// 所以选「仅网络」时蓝牙照样连着，只是不下发开锁 / 锁车指令。
    var chMode: Int {
        get {
            let v = num(StoreKey.chMode, Logic.MODE_SMART)
            return (v == Logic.MODE_BLE || v == Logic.MODE_NET) ? v : Logic.MODE_SMART
        }
        set { putNum(StoreKey.chMode, newValue) }
    }

    /// 通知与震动。默认**开**。
    var notifyEnabled: Bool {
        get { return flag(StoreKey.notifyOn, true) }
        set { putFlag(StoreKey.notifyOn, newValue) }
    }

    /// 洗车 / 代客模式的截止时刻；0 表示没开
    var washUntil: Int64 {
        get { return lng(StoreKey.washUntil, 0) }
        set { putLng(StoreKey.washUntil, newValue) }
    }

    // MARK: - 1.84 菱菱邦（52Car 渠道）

    /// B 账号的 Access Token。读写都顺手去首尾空白，防止粘贴时带换行。
    var llbToken: String {
        get { return str(StoreKey.llbToken).trimmingCharacters(in: .whitespacesAndNewlines) }
        set { put(StoreKey.llbToken, newValue.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }

    /// 车辆 VIN（预约充电接口必传）。读到车况后自动写入。
    var llbVin: String {
        get { return str(StoreKey.llbVin) }
        set { put(StoreKey.llbVin, newValue) }
    }

    /// 1.87：B 账号登录手机号（只用于登录框回填；密码存 Keychain）
    var llbMobile: String {
        get { return str(StoreKey.llbMobile) }
        set { put(StoreKey.llbMobile, newValue.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }

    /// 1.93：refresh_token（登录接口返回；退出登录清掉）
    var llbRefreshToken: String {
        get { return str(StoreKey.llbRefresh).trimmingCharacters(in: .whitespacesAndNewlines) }
        set { put(StoreKey.llbRefresh, newValue.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }

    /// 1.93：Access Token 过期时刻（秒级时间戳；0 = 不知道）
    var llbTokenExpiresAt: Int64 {
        get { return lng(StoreKey.llbTokenExpire, 0) }
        set { putLng(StoreKey.llbTokenExpire, newValue) }
    }

    /// 1.93：使用日记里里程条目上次写入的日期
    var llbDiaryDay: String {
        get { return str(StoreKey.llbDiaryDay) }
        set { put(StoreKey.llbDiaryDay, newValue) }
    }

    /// 1.93：今日能耗统计（日期 / 里程 km / 用电 kWh / 上次里程 / 上次 kWh）
    var llbEcoDay: String {
        get { return str(StoreKey.llbEcoDay) }
        set { put(StoreKey.llbEcoDay, newValue) }
    }
    var llbEcoKm: String {
        get { return str(StoreKey.llbEcoKm) }
        set { put(StoreKey.llbEcoKm, newValue) }
    }
    var llbEcoKwh: String {
        get { return str(StoreKey.llbEcoKwh) }
        set { put(StoreKey.llbEcoKwh, newValue) }
    }
    /// 2.58：今日行驶耗电（度，字符串）—— 车在动时消耗，用于百公里电耗
    var llbEcoDriveKwh: String {
        get { return str(StoreKey.llbEcoDriveKwh) }
        set { put(StoreKey.llbEcoDriveKwh, newValue) }
    }
    /// 2.58：今日怠速耗电（度，字符串）—— 车没动但上电时的消耗，单独统计
    /// 2.64：只有 READY 上电且没动才算怠速；熄火停放改记 llbEcoParkKwh
    var llbEcoIdleKwh: String {
        get { return str(StoreKey.llbEcoIdleKwh) }
        set { put(StoreKey.llbEcoIdleKwh, newValue) }
    }
    /// 2.64：今日驻车耗电（度，字符串）—— 熄火停放（未上电）时的电量净变化
    var llbEcoParkKwh: String {
        get { return str(StoreKey.llbEcoParkKwh) }
        set { put(StoreKey.llbEcoParkKwh, newValue) }
    }
    /// 2.58：上次能耗采样时刻（秒级时间戳字符串）
    var llbEcoLastTs: String {
        get { return str(StoreKey.llbEcoLastTs) }
        set { put(StoreKey.llbEcoLastTs, newValue) }
    }
    /// 2.60：今日起点总里程（今天第一帧读到的总里程读数，公里字符串）
    var llbEcoStartMile: String {
        get { return str(StoreKey.llbEcoStartMile) }
        set { put(StoreKey.llbEcoStartMile, newValue) }
    }
    var llbEcoLastMile: String {
        get { return str(StoreKey.llbEcoLastMile) }
        set { put(StoreKey.llbEcoLastMile, newValue) }
    }
    var llbEcoLastKwh: String {
        get { return str(StoreKey.llbEcoLastKwh) }
        set { put(StoreKey.llbEcoLastKwh, newValue) }
    }
    /// 1.93：上次看到的充电状态（"1" 充电中 / "0" 未充电 / "" 未知）
    var llbLastCharging: String {
        get { return str(StoreKey.llbLastCharging) }
        set { put(StoreKey.llbLastCharging, newValue) }
    }
    /// 1.93：本次充电已提醒过的电量里程碑（0 / 80 / 91 / 100）
    var llbChargeMilestone: Int {
        get { return num(StoreKey.llbChargeMilestone, 0) }
        set { putNum(StoreKey.llbChargeMilestone, newValue) }
    }

    // MARK: - 2.33 每日能耗历史

    /// 读每日能耗历史（按日期升序）。失败 / 空返回 []。
    func loadEnergyHistory() -> [EnergyDay] {
        guard let s = d.string(forKey: StoreKey.energyHistory),
              let data = s.data(using: .utf8),
              let list = try? JSONDecoder().decode([EnergyDay].self, from: data) else {
            return []
        }
        return list.sorted { $0.day < $1.day }
    }

    /// 写每日能耗历史（按日期去重、升序后落盘）
    func saveEnergyHistory(_ list: [EnergyDay]) {
        var dict: [String: EnergyDay] = [:]
        for e in list { dict[e.day] = e }   // 同日覆盖，保留最新
        let sorted = dict.values.sorted { $0.day < $1.day }
        if let data = try? JSONEncoder().encode(sorted),
           let s = String(data: data, encoding: .utf8) {
            d.set(s, forKey: StoreKey.energyHistory)
        }
    }

    /// 追加 / 更新某一天的能耗记录（读完-改-写回）
    func upsertEnergyDay(_ day: EnergyDay) {
        var list = loadEnergyHistory()
        list.removeAll { $0.day == day.day }
        list.append(day)
        saveEnergyHistory(list)
    }

    /// 2.53：清空能耗历史里「非今天」的所有天，只留今天（今天的由 archiveTodayEnergy 继续维护）。
    /// 返回删除的天数。
    func clearEnergyHistoryExceptToday() -> Int {
        let today = Diary.ymd(Date())
        let list = loadEnergyHistory()
        let kept = list.filter { $0.day == today }
        saveEnergyHistory(kept)
        return list.count - kept.count
    }

    // MARK: - 2.44 B 账号总里程每日快照

    /// 读总里程快照（按日期升序）。失败 / 空返回 []。
    func loadMileageSnapshots() -> [MileageSnapshot] {
        guard let s = d.string(forKey: StoreKey.mileageSnapshots),
              let data = s.data(using: .utf8),
              let list = try? JSONDecoder().decode([MileageSnapshot].self, from: data) else {
            return []
        }
        return list.sorted { $0.day < $1.day }
    }

    /// 追加 / 更新某一天的总里程快照（同日覆盖成最新读数）。
    func upsertMileageSnapshot(_ snap: MileageSnapshot) {
        var list = loadMileageSnapshots()
        list.removeAll { $0.day == snap.day }
        list.append(snap)
        var dict: [String: MileageSnapshot] = [:]
        for e in list { dict[e.day] = e }
        let sorted = dict.values.sorted { $0.day < $1.day }
        if let data = try? JSONEncoder().encode(sorted),
           let s = String(data: data, encoding: .utf8) {
            d.set(s, forKey: StoreKey.mileageSnapshots)
        }
    }

    /// 某一天的总里程表读数（公里）；没有快照返回 nil。
    func mileageOdo(onDay day: String) -> Double? {
        return loadMileageSnapshots().first(where: { $0.day == day })?.odo
    }

    // MARK: - 2.48 小时级能耗采样点（自定义时段查询）

    /// 读能耗采样点（按时间升序）。失败 / 空返回 []。
    func loadEnergySamples() -> [EnergySample] {
        guard let s = d.string(forKey: StoreKey.energySamples),
              let data = s.data(using: .utf8),
              let list = try? JSONDecoder().decode([EnergySample].self, from: data) else {
            return []
        }
        return list.sorted { $0.ts < $1.ts }
    }

    /// 追加一条能耗采样点（带节流：与上一条间隔 < 10 分钟则跳过）。
    /// 保留最近 90 天，更早的截断，防无限膨胀。
    func appendEnergySample(kwh: Double, odo: Double, now: Date = Date()) {
        var list = loadEnergySamples()
        let ts = Int64(now.timeIntervalSince1970)
        if let last = list.last, ts - last.ts < 600 { return }
        list.append(EnergySample(ts: ts, kwh: kwh, odo: odo))
        // 只保留 90 天
        let cutoff = ts - Int64(90 * 86400)
        list = list.filter { $0.ts >= cutoff }
        if let data = try? JSONEncoder().encode(list),
           let s = String(data: data, encoding: .utf8) {
            d.set(s, forKey: StoreKey.energySamples)
        }
    }

    /// 2.50：追加一条完整车辆状态快照（含能耗 + 电压/电流/SOC/温度/充电/锁/上电/坐标）。
    /// 与 `appendEnergySample` 共用同一存储键与节流（10 分钟一条、保留 90 天），
    /// 旧数据（只有能耗三字段）会被新快照覆盖成完整字段。
    func appendStatusSample(_ s: EnergySample, now: Date = Date()) {
        var list = loadEnergySamples()
        let ts = Int64(now.timeIntervalSince1970)
        if let last = list.last, ts - last.ts < 600 { return }
        list.append(s)
        // 只保留 90 天
        let cutoff = ts - Int64(90 * 86400)
        list = list.filter { $0.ts >= cutoff }
        if let data = try? JSONEncoder().encode(list),
           let str = String(data: data, encoding: .utf8) {
            d.set(str, forKey: StoreKey.energySamples)
        }
    }

    /// 2.44：今日里程统一取数（公里）。
    /// 优先「今天总里程快照 − 昨天快照」（跨天校准，不依赖 App 中间是否刷新），
    /// 快照没凑齐（今天起才建档）退回 `llbEcoKm`（实时增量累加）。
    /// 能耗面板、车辆信息页都用它，保证各处「今日里程」数字一致。
    func todayMileageKm(now: Date = Date()) -> Double {
        let cal = Calendar.current
        let today = Diary.ymd(now)
        let yesterday = Diary.ymd(cal.date(byAdding: .day, value: -1, to: now) ?? now)
        // 2.60：统一走总里程差 —— 今日最新总里程 − 今天第一帧读到的起点里程（llbEcoStartMile）。
        // 每天第一次打开 App 时读到的总里程就是今天的起点；之后只要拿到新读数，差值自然累计。
        if llbEcoDay == today,
           let base = Double(llbEcoStartMile.trimmingCharacters(in: .whitespacesAndNewlines)), base > 0,
           let cur = mileageOdo(onDay: today) {
            let diff = cur - base
            if diff >= 0 { return diff }
        }
        // 兜底（2.60 升级当天还没拿到起点 / 今天还没刷新）：昨日快照差，再不行用逐帧增量
        if let cur = mileageOdo(onDay: today),
           let prev = mileageOdo(onDay: yesterday) {
            let diff = cur - prev
            if diff >= 0 { return diff }
        }
        return Double(llbEcoKm) ?? 0
    }

    /// 本次充电开始时的剩余度数锚点（kWh 字符串）
    var energyChargeStartKwh: String {
        get { return str(StoreKey.energyChargeStartKwh) }
        set { put(StoreKey.energyChargeStartKwh, newValue) }
    }

    /// 当日充电度数累计所属的日期（yyyy-MM-dd，用于跨天清零）
    var energyChargeDay: String {
        get { return str(StoreKey.energyChargeDay) }
        set { put(StoreKey.energyChargeDay, newValue) }
    }

    /// 当日已充入度数累计（kWh 字符串）
    var energyChargeDayKwh: String {
        get { return str(StoreKey.energyChargeDayKwh) }
        set { put(StoreKey.energyChargeDayKwh, newValue) }
    }

    /// 2.34：当日充电费用累计（元，字符串）
    var energyChargeDayCost: String {
        get { return str(StoreKey.energyChargeDayCost) }
        set { put(StoreKey.energyChargeDayCost, newValue) }
    }

    // MARK: - 2.35 充电记录（每次充电一条）

    /// 读充电记录（按开始时间升序）。失败 / 空返回 []。
    func loadChargeRecords() -> [ChargeRecord] {
        guard let s = d.string(forKey: StoreKey.chargeRecords),
              let data = s.data(using: .utf8),
              let list = try? JSONDecoder().decode([ChargeRecord].self, from: data) else {
            return []
        }
        return list.sorted { $0.startAt < $1.startAt }
    }

    /// 写充电记录（按开始时间升序后落盘）
    func saveChargeRecords(_ list: [ChargeRecord]) {
        let sorted = list.sorted { $0.startAt < $1.startAt }
        if let data = try? JSONEncoder().encode(sorted),
           let s = String(data: data, encoding: .utf8) {
            d.set(s, forKey: StoreKey.chargeRecords)
        }
    }

    /// 追加 / 更新一条充电记录（按 id 去重）
    func upsertChargeRecord(_ rec: ChargeRecord) {
        var list = loadChargeRecords()
        list.removeAll { $0.id == rec.id }
        list.append(rec)
        saveChargeRecords(list)
    }

    /// 2.53：清空「非今天」开始的充电记录，只留今天。返回删除条数。
    func clearChargeRecordsExceptToday() -> Int {
        let today = Diary.ymd(Date())
        let list = loadChargeRecords()
        // 2.54：跨天充电（昨天插枪、今天拔枪）其 startAt 在昨天、endAt 在今天，
        // 用「开始或结束任一时刻落在今天」判定保留，避免跨天充电被误删。
        let kept = list.filter {
            let s = Diary.ymd(Date(timeIntervalSince1970: TimeInterval($0.startAt)))
            if s == today { return true }
            // 进行中记录（endAt==0）只按开始日判；已结束的再看结束日。
            if $0.endAt > 0 {
                let e = Diary.ymd(Date(timeIntervalSince1970: TimeInterval($0.endAt)))
                return e == today
            }
            return false
        }
        saveChargeRecords(kept)
        return list.count - kept.count
    }

    /// 2.54：一键清空「全部能耗 + 充电数据」——能耗历史、充电记录、当日累计、
    /// 里程快照、能耗采样点、充电/里程锚点全部删除，让统计从零重新累计。
    /// 不动登录态、车辆信息、设置、保养记录、使用日记等其它数据。
    func clearAllEnergyData() {
        let keys: [String] = [
            StoreKey.energyHistory,
            StoreKey.chargeRecords,
            StoreKey.energyChargeStartKwh,
            StoreKey.energyChargeDay,
            StoreKey.energyChargeDayKwh,
            StoreKey.energyChargeDayCost,
            StoreKey.llbEcoDay,
            StoreKey.llbEcoKm,
            StoreKey.llbEcoKwh,
            StoreKey.llbEcoDriveKwh,
            StoreKey.llbEcoIdleKwh,
            StoreKey.llbEcoParkKwh,
            StoreKey.llbEcoStartMile,
            StoreKey.llbEcoLastMile,
            StoreKey.llbEcoLastKwh,
            StoreKey.llbEcoLastTs,
            StoreKey.llbLastCharging,
            StoreKey.llbChargeMilestone,
            StoreKey.mileageSnapshots,
            StoreKey.energySamples
        ]
        for k in keys { d.removeObject(forKey: k) }
    }

    // MARK: - 2.50 车辆保养记录（每次保养一条）

    /// 读保养记录（按日期升序）。失败 / 空返回 []。
    func loadMaintenanceRecords() -> [MaintenanceRecord] {
        guard let s = d.string(forKey: StoreKey.maintenanceRecords),
              let data = s.data(using: .utf8),
              let list = try? JSONDecoder().decode([MaintenanceRecord].self, from: data) else {
            return []
        }
        return list.sorted { $0.dateAt < $1.dateAt }
    }

    /// 写保养记录（按日期升序后落盘）
    func saveMaintenanceRecords(_ list: [MaintenanceRecord]) {
        let sorted = list.sorted { $0.dateAt < $1.dateAt }
        if let data = try? JSONEncoder().encode(sorted),
           let s = String(data: data, encoding: .utf8) {
            d.set(s, forKey: StoreKey.maintenanceRecords)
        }
    }

    /// 追加 / 更新一条保养记录（按 id 去重）
    func upsertMaintenanceRecord(_ rec: MaintenanceRecord) {
        var list = loadMaintenanceRecords()
        list.removeAll { $0.id == rec.id }
        list.append(rec)
        saveMaintenanceRecords(list)
    }

    /// 删除一条保养记录（按 id）
    func deleteMaintenanceRecord(id: String) {
        var list = loadMaintenanceRecords()
        list.removeAll { $0.id == id }
        saveMaintenanceRecords(list)
    }

    // MARK: - 1.96 菱菱邦多账号槽

    /// 默认 4 个空槽（账号一~账号四）；已存的 JSON 缺槽位 / 解析失败时补全
    var llbSlots: [LLBSlot] {
        get {
            var arr: [LLBSlot] = []
            if let s = d.string(forKey: StoreKey.llbSlots),
               let data = s.data(using: .utf8),
               let list = try? JSONDecoder().decode([LLBSlot].self, from: data) {
                arr = list
            }
            for id in 1...4 where !arr.contains(where: { $0.id == id }) {
                arr.append(LLBSlot(id: id, name: "", mobile: ""))
            }
            arr.sort { $0.id < $1.id }
            return arr
        }
        set {
            let sorted = newValue.sorted { $0.id < $1.id }
            if let data = try? JSONEncoder().encode(sorted),
               let s = String(data: data, encoding: .utf8) {
                d.set(s, forKey: StoreKey.llbSlots)
            }
        }
    }

    /// 当前正在使用的槽位 id（0 = 手动登录 / 没有槽位）
    var llbActiveSlot: Int {
        get { return num(StoreKey.llbActiveSlot, 0) }
        set { putNum(StoreKey.llbActiveSlot, newValue) }
    }

    // MARK: - 2.11 车辆信息本地缓存

    /// 读车辆信息缓存（JSON → LLBStatus），失败返回 nil
    func loadLLBStatus() -> LLBStatus? {
        guard let s = d.string(forKey: StoreKey.llbStatusCache),
              let data = s.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(LLBStatus.self, from: data)
    }

    /// 写车辆信息缓存
    func saveLLBStatus(_ st: LLBStatus) {
        if let data = try? JSONEncoder().encode(st),
           let s = String(data: data, encoding: .utf8) {
            d.set(s, forKey: StoreKey.llbStatusCache)
            d.set(Double(Date().timeIntervalSince1970), forKey: StoreKey.llbCacheAt)
        }
    }

    /// 读预约充电缓存
    func loadLLBReserve() -> LLBReserve? {
        guard let s = d.string(forKey: StoreKey.llbReserveCache),
              let data = s.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(LLBReserve.self, from: data)
    }

    /// 写预约充电缓存
    func saveLLBReserve(_ rv: LLBReserve) {
        if let data = try? JSONEncoder().encode(rv),
           let s = String(data: data, encoding: .utf8) {
            d.set(s, forKey: StoreKey.llbReserveCache)
        }
    }

    /// 缓存写入时刻（秒级时间戳，0 = 没有缓存）
    var llbCacheAt: Int64 {
        get { return lng(StoreKey.llbCacheAt, 0) }
    }

    /// 清空车辆信息缓存（换账号 / 退出登录时调）
    func clearLLBCache() {
        d.removeObject(forKey: StoreKey.llbStatusCache)
        d.removeObject(forKey: StoreKey.llbReserveCache)
        d.removeObject(forKey: StoreKey.llbCacheAt)
    }

    // MARK: - 2.12 A 账号车况缓存

    /// 读 A 账号车况缓存，失败返回 nil
    func loadACarState() -> ACarState? {
        guard let s = d.string(forKey: StoreKey.aCarStateCache),
              let data = s.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(ACarState.self, from: data)
    }

    /// 写 A 账号车况缓存
    func saveACarState(_ st: ACarState) {
        if let data = try? JSONEncoder().encode(st),
           let s = String(data: data, encoding: .utf8) {
            d.set(s, forKey: StoreKey.aCarStateCache)
        }
    }

    /// 清空 A 账号车况缓存（退出登录时调）
    func clearACarState() {
        d.removeObject(forKey: StoreKey.aCarStateCache)
    }
}

/// 2.12：A 账号（五菱控车）车况快照。冷启动时读回，顶部「已锁车 / 车机在线 / 熄火」
/// 直接显示上次状态，不再从「未锁车 / 未连接 / —」闪变到真实值。
struct ACarState: Codable {
    /// 云端车况读数（坐标 / 电压 / 温度 / 车速 / 车机在线状态等）
    var car: CarAPI.Car?
    /// 车锁状态：true = 已锁车
    var armed: Bool
    /// 是否已拿到可靠锁态（false 时界面走云端锁态兜底 / 显示未知）
    var armedKnown: Bool
    /// 车辆状态文字：行驶中 / 已启动 / ACC 通电 / 熄火
    var vehStateText: String
    /// 车辆状态是否已确定（false 时显示「—」）
    var vehStateShown: Bool
    /// 2.12：车辆所在地名（高德逆地理），冷启动直接显示，不用重新联网查
    var placeText: String
    /// 缓存写入时刻（秒级时间戳）
    var cachedAt: Int64
}

/// 2.33：一天的能耗统计（里程 / 耗电 / 充电度数 / 百公里电耗）。
/// 永久保留，按「日期」一天一条，`upsertEnergyDay` 保证同日只留最新。
struct EnergyDay: Codable, Identifiable, Equatable {
    /// 日期 "yyyy-MM-dd"
    var day: String
    /// 当日行驶里程（公里，小数）
    var km: Double
    /// 当日总耗电（度 / kWh，小数）= driveKwh + idleKwh + parkKwh
    var usedKwh: Double
    /// 当日充入度数（度 / kWh，小数）
    var chargedKwh: Double
    /// 2.34：当日充电费用（元，手动填写累加，小数）
    var chargedCost: Double
    /// 2.58：当日行驶耗电（度）—— 车在动（里程上涨）时的电量降幅，百公里电耗只用它算
    var driveKwh: Double = 0
    /// 2.58：当日怠速耗电（度）—— 车没动（里程没涨）但耗掉的电（瞬时功耗积分 + 电量降幅兜底）
    /// 2.64：只含 READY 上电且没动的那部分
    var idleKwh: Double = 0
    /// 2.64：当日驻车耗电（度）—— 熄火停放（未上电）时的电量净变化，不算怠速
    var parkKwh: Double = 0

    var id: String { return day }

    /// 2.58 自定义解码：老版本数据没有 driveKwh / idleKwh 两个字段，缺省补 0。
    /// 2.64：再加 parkKwh（老数据缺省 0）。
    /// 编码仍走编译器合成的 encode(to:)（按下面的 CodingKeys）。
    enum CodingKeys: String, CodingKey {
        case day, km, usedKwh, chargedKwh, chargedCost, driveKwh, idleKwh, parkKwh
    }

    init(day: String, km: Double, usedKwh: Double, chargedKwh: Double, chargedCost: Double,
         driveKwh: Double = 0, idleKwh: Double = 0, parkKwh: Double = 0) {
        self.day = day
        self.km = km
        self.usedKwh = usedKwh
        self.chargedKwh = chargedKwh
        self.chargedCost = chargedCost
        self.driveKwh = driveKwh
        self.idleKwh = idleKwh
        self.parkKwh = parkKwh
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        day = try c.decode(String.self, forKey: .day)
        km = try c.decodeIfPresent(Double.self, forKey: .km) ?? 0
        usedKwh = try c.decodeIfPresent(Double.self, forKey: .usedKwh) ?? 0
        chargedKwh = try c.decodeIfPresent(Double.self, forKey: .chargedKwh) ?? 0
        chargedCost = try c.decodeIfPresent(Double.self, forKey: .chargedCost) ?? 0
        driveKwh = try c.decodeIfPresent(Double.self, forKey: .driveKwh) ?? 0
        idleKwh = try c.decodeIfPresent(Double.self, forKey: .idleKwh) ?? 0
        parkKwh = try c.decodeIfPresent(Double.self, forKey: .parkKwh) ?? 0
    }

    /// 2.58：算百公里电耗用的「行驶耗电」。
    /// 有拆分数据（任一项 > 0）就严格用 driveKwh；老数据两项都是 0，退回 usedKwh，
    /// 保证历史日期的百公里电耗和升级前一致。
    var driveUsedKwh: Double {
        if driveKwh > 0 || idleKwh > 0 || parkKwh > 0 { return driveKwh }
        return usedKwh
    }

    /// 百公里电耗（度 / 100km）。分级判定：
    /// 1. 里程 < 3 km 或行驶耗电为 0 → nil（2.66 起门槛由 1 km 提到 3 km：
    ///    里程是整数公里、电量 0.1 度一档，1~2 km 的短途读数抖动会被放大几十倍，无统计意义）。
    /// 2. 正常区间 0 ~ 60 度 → 返回真实值（正常纯电车约 8~25 度）。
    /// 3. > 60 度 → nil（里程与耗电错位/极端短途，视为异常，界面显示「—」）。
    /// 2.58：分子只用行驶耗电，怠速耗电不再被摊进百公里电耗。
    var per100km: Double? {
        let d = driveUsedKwh
        guard km >= EnergyDay.minKmForPer100 else { return nil }
        let v = d / km * 100
        return v <= 60.0 ? v : nil
    }

    /// 2.66：显示百公里电耗的最小当日里程门槛（km）。
    static let minKmForPer100: Double = 3.0
}

/// 2.44：B 账号总里程表每日快照。
/// 每天把 B 账号（菱菱邦）下发的总里程表读数（`mileage`，整数公里）存一条，
/// 同日覆盖成最新值。历史轨迹页用「相邻两天快照差值」还原某天跑了多远。
struct MileageSnapshot: Codable, Identifiable, Equatable {
    /// 日期 "yyyy-MM-dd"
    var day: String
    /// 当天最后一次看到的总里程表读数（公里，整数）
    var odo: Double

    var id: String { return day }
}

/// 2.48：一条小时级能耗采样点。原始读数序列，用于「自定义时段」查询。
/// 每次刷新若与上一条间隔 ≥ 节流阈值（10 分钟）就追加一条，避免随轮询无限膨胀。
///
/// 2.50：扩展成「车辆状态快照」—— 除能耗（剩余度数/里程）外，再加电压/电流/SOC/
/// 续航/电池电机温度/充电/锁态/上电/坐标，供「车辆状态历史」长期本地保存。
/// 新增字段全部给默认值 + 自定义解码兜底，旧数据（只有 ts/kwh/odo）也能正常读。
struct EnergySample: Codable, Identifiable, Equatable {
    /// 采样时刻（秒级时间戳）
    var ts: Int64
    /// 剩余电量度数（kWh，车机 leftBatteryPower）
    var kwh: Double
    /// 总里程表读数（公里）
    var odo: Double
    /// 2.50：动力电池电压（V）
    var voltage: Double = 0
    /// 2.50：电流（A，充电为负、放电为正）
    var current: Double = 0
    /// 2.50：电量百分比 SOC（0~100）
    var soc: Double = 0
    /// 2.50：续航（公里）
    var range: Double = 0
    /// 2.50：电池温度（℃）
    var batteryTemp: Double = 0
    /// 2.50：电机温度（℃）
    var motorTemp: Double = 0
    /// 2.50：是否充电中
    var charging: Bool = false
    /// 2.50：是否已上电（行驶/READY）
    var powered: Bool = false
    /// 2.50：是否已锁车（nil = 读不到）
    var locked: Bool? = nil
    /// 2.50：车辆坐标（WGS-84）
    var lat: Double = 0
    var lng: Double = 0

    var id: Int64 { return ts }

    /// 自定义解码：2.50 之前的老数据只有 ts/kwh/odo 三个字段，其余走默认值。
    enum CodingKeys: String, CodingKey {
        case ts, kwh, odo, voltage, current, soc, range
        case batteryTemp, motorTemp, charging, powered, locked, lat, lng
    }

    init(ts: Int64, kwh: Double, odo: Double) {
        self.ts = ts
        self.kwh = kwh
        self.odo = odo
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ts = try c.decode(Int64.self, forKey: .ts)
        kwh = try c.decodeIfPresent(Double.self, forKey: .kwh) ?? 0
        odo = try c.decodeIfPresent(Double.self, forKey: .odo) ?? 0
        voltage = try c.decodeIfPresent(Double.self, forKey: .voltage) ?? 0
        current = try c.decodeIfPresent(Double.self, forKey: .current) ?? 0
        soc = try c.decodeIfPresent(Double.self, forKey: .soc) ?? 0
        range = try c.decodeIfPresent(Double.self, forKey: .range) ?? 0
        batteryTemp = try c.decodeIfPresent(Double.self, forKey: .batteryTemp) ?? 0
        motorTemp = try c.decodeIfPresent(Double.self, forKey: .motorTemp) ?? 0
        charging = try c.decodeIfPresent(Bool.self, forKey: .charging) ?? false
        powered = try c.decodeIfPresent(Bool.self, forKey: .powered) ?? false
        locked = try c.decodeIfPresent(Bool.self, forKey: .locked)
        lat = try c.decodeIfPresent(Double.self, forKey: .lat) ?? 0
        lng = try c.decodeIfPresent(Double.self, forKey: .lng) ?? 0
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(ts, forKey: .ts)
        try c.encode(kwh, forKey: .kwh)
        try c.encode(odo, forKey: .odo)
        try c.encode(voltage, forKey: .voltage)
        try c.encode(current, forKey: .current)
        try c.encode(soc, forKey: .soc)
        try c.encode(range, forKey: .range)
        try c.encode(batteryTemp, forKey: .batteryTemp)
        try c.encode(motorTemp, forKey: .motorTemp)
        try c.encode(charging, forKey: .charging)
        try c.encode(powered, forKey: .powered)
        try c.encodeIfPresent(locked, forKey: .locked)
        try c.encode(lat, forKey: .lat)
        try c.encode(lng, forKey: .lng)
    }
}

/// 2.35：一次充电记录（每次充电一条，永久保留）。
/// 充电开始时记锚点（时间 / 剩余度数 / 车机坐标），结束时算出充入度数并落盘，
/// 位置由车机坐标反查地名（高德 regeo），费用由用户手动按次填写。
struct ChargeRecord: Codable, Identifiable, Equatable {
    /// 唯一 id：充电开始时刻（秒级时间戳字符串），同一次充电只留一条
    var id: String
    /// 充电开始时刻（秒级时间戳）
    var startAt: Int64
    /// 充电结束时刻（秒级时间戳）；0 = 还没结束（异常中断 / 仍在充）
    var endAt: Int64
    /// 开始剩余电量度数（kWh）
    var startKwh: Double
    /// 结束剩余电量度数（kWh）
    var endKwh: Double
    /// 本次充入度数（kWh）
    var gainedKwh: Double
    /// 充电费用（元，手动按次填写）
    var cost: Double
    /// 充电开始时的车机坐标（WGS-84，0 = 没拿到）
    var lat: Double
    var lng: Double
    /// 充电位置地名（高德逆地理，空 = 没反查到 / 没坐标）
    var place: String
    /// 2.37：充电方式（0 = 慢充，1 = 快充）
    var chargeType: Int
    /// 2.65：费用来源（0 = 程序自动估价 / 未确认，1 = 用户手动填写确认）。
    /// 只有手动确认过的记录才参与「平均电价」计算，避免系统按均价估价、均价又被估价结果反过来
    /// 锁定在初始种子（0.65）上，永远变不成真实电价。
    var costSource: Int

    /// JSON 键（与字段同名）
    enum CodingKeys: String, CodingKey {
        case id, startAt, endAt, startKwh, endKwh, gainedKwh, cost, lat, lng, place, chargeType, costSource
    }

    /// 完整构造（chargeType 默认慢充，costSource 默认自动估价，兼容旧调用）
    init(id: String, startAt: Int64, endAt: Int64, startKwh: Double, endKwh: Double,
         gainedKwh: Double, cost: Double, lat: Double, lng: Double, place: String,
         chargeType: Int = 0, costSource: Int = 0) {
        self.id = id
        self.startAt = startAt
        self.endAt = endAt
        self.startKwh = startKwh
        self.endKwh = endKwh
        self.gainedKwh = gainedKwh
        self.cost = cost
        self.lat = lat
        self.lng = lng
        self.place = place
        self.chargeType = chargeType
        self.costSource = costSource
    }

    /// 自定义解码：旧数据没有 chargeType 字段时默认慢充（0），保证向后兼容。
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        startAt = try c.decode(Int64.self, forKey: .startAt)
        endAt = try c.decodeIfPresent(Int64.self, forKey: .endAt) ?? 0
        startKwh = try c.decodeIfPresent(Double.self, forKey: .startKwh) ?? 0
        endKwh = try c.decodeIfPresent(Double.self, forKey: .endKwh) ?? 0
        gainedKwh = try c.decodeIfPresent(Double.self, forKey: .gainedKwh) ?? 0
        cost = try c.decodeIfPresent(Double.self, forKey: .cost) ?? 0
        lat = try c.decodeIfPresent(Double.self, forKey: .lat) ?? 0
        lng = try c.decodeIfPresent(Double.self, forKey: .lng) ?? 0
        place = try c.decodeIfPresent(String.self, forKey: .place) ?? ""
        chargeType = try c.decodeIfPresent(Int.self, forKey: .chargeType) ?? 0
        // 2.65：旧记录没有 costSource，一律按「自动估价 / 未确认」处理（默认 0），
        // 不参与平均电价；用户在记录里手动改一次费用后即标记为已确认。
        costSource = try c.decodeIfPresent(Int.self, forKey: .costSource) ?? 0
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(startAt, forKey: .startAt)
        try c.encode(endAt, forKey: .endAt)
        try c.encode(startKwh, forKey: .startKwh)
        try c.encode(endKwh, forKey: .endKwh)
        try c.encode(gainedKwh, forKey: .gainedKwh)
        try c.encode(cost, forKey: .cost)
        try c.encode(lat, forKey: .lat)
        try c.encode(lng, forKey: .lng)
        try c.encode(place, forKey: .place)
        try c.encode(chargeType, forKey: .chargeType)
        try c.encode(costSource, forKey: .costSource)
    }

    /// 充入度数（优先用落盘值；没算出来时用起止差兜底）
    var kwh: Double {
        if gainedKwh > 0 { return gainedKwh }
        if endKwh > startKwh { return endKwh - startKwh }
        return 0
    }

    /// 2.36：本次单价（元 / 度）。费用与度数都有效时才返回，否则 nil。
    var pricePerKwh: Double? {
        let k = kwh
        guard k > 0.001, cost > 0 else { return nil }
        return cost / k
    }

    /// 2.37：充电方式文案
    var chargeTypeText: String { return chargeType == 1 ? "快充" : "慢充" }

    /// 2.65：这条记录的费用是否由用户手动确认过（只有确认过的才进平均电价）
    var costConfirmed: Bool { return costSource == 1 }

    /// 2.48：是否仍在充电（endAt == 0 表示插枪后还没结束）。
    var isInProgress: Bool { return endAt <= 0 }

    /// 2.37：充电耗时（秒）。没结束时间或异常时返回 0。
    var durationSec: Int64 {
        guard endAt > startAt else { return 0 }
        return endAt - startAt
    }

    /// 2.37：充电耗时文案（如「3小时45分」「42分钟」）
    var durationText: String {
        let s = durationSec
        guard s > 0 else { return "—" }
        let mins = s / 60
        if mins < 1 { return "不足1分钟" }
        let h = mins / 60
        let m = mins % 60
        if h > 0 { return m > 0 ? "\(h)小时\(m)分" : "\(h)小时" }
        return "\(m)分钟"
    }
}

/// 2.50：一条车辆保养记录（每次保养一条，永久保留，全部手动填写）。
/// 里程、保养项目、费用均由用户手动录入；可选记「下次保养里程」做提醒。
struct MaintenanceRecord: Codable, Identifiable, Equatable {
    /// 唯一 id：记录创建时刻（秒级时间戳字符串）
    var id: String
    /// 保养日期（秒级时间戳）
    var dateAt: Int64
    /// 保养时的总里程（公里，手动填）
    var odo: Double
    /// 保养项目列表（可预设勾选 + 自定义文字）
    var items: [String]
    /// 保养费用（元，选填，0 = 没填）
    var cost: Double
    /// 下次建议保养里程（公里，选填，0 = 没填）
    var nextOdo: Double
    /// 备注（选填）
    var note: String

    /// JSON 键（与字段同名）
    enum CodingKeys: String, CodingKey {
        case id, dateAt, odo, items, cost, nextOdo, note
    }

    init(id: String, dateAt: Int64, odo: Double, items: [String],
         cost: Double = 0, nextOdo: Double = 0, note: String = "") {
        self.id = id
        self.dateAt = dateAt
        self.odo = odo
        self.items = items
        self.cost = cost
        self.nextOdo = nextOdo
        self.note = note
    }

    /// 自定义解码：向后兼容（旧数据缺字段时给默认值）
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        dateAt = try c.decodeIfPresent(Int64.self, forKey: .dateAt) ?? 0
        odo = try c.decodeIfPresent(Double.self, forKey: .odo) ?? 0
        items = try c.decodeIfPresent([String].self, forKey: .items) ?? []
        cost = try c.decodeIfPresent(Double.self, forKey: .cost) ?? 0
        nextOdo = try c.decodeIfPresent(Double.self, forKey: .nextOdo) ?? 0
        note = try c.decodeIfPresent(String.self, forKey: .note) ?? ""
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(dateAt, forKey: .dateAt)
        try c.encode(odo, forKey: .odo)
        try c.encode(items, forKey: .items)
        try c.encode(cost, forKey: .cost)
        try c.encode(nextOdo, forKey: .nextOdo)
        try c.encode(note, forKey: .note)
    }
}


// ==========================================================================
//  SXKC/Core/Keychain.swift  ——  钥匙串（菱菱邦登录手机号与密码）
// ==========================================================================

/// 1.87：菱菱邦（B 账号）登录用的手机号与密码存取。
///
/// 密码只进系统 Keychain（`kSecClassGenericPassword`，`ThisDeviceOnly` 不随备份走），
/// 不写 UserDefaults、不进日志。Access Token 仍走原来的 `Store.llbToken`（换 Token 后自动更新）。
enum Keychain {

    private static let service = "cn.sxkc.llb"

    static let mobileKey = "mobile"
    static let passwordKey = "password"

    /// 1.96：菱菱邦多账号槽位各自的密码（账号一~账号四）
    static func slotPasswordKey(_ id: Int) -> String {
        return "llb_slot_password_\(id)"
    }

    /// 写入（有同账号旧值先删再写）
    @discardableResult
    static func set(_ value: String, for account: String) -> Bool {
        delete(account)
        guard !value.isEmpty, let data = value.data(using: .utf8) else { return false }
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }

    /// 读取；没有或失败返回空串
    static func get(_ account: String) -> String {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        guard st == errSecSuccess, let d = out as? Data else { return "" }
        return String(data: d, encoding: .utf8) ?? ""
    }

    static func delete(_ account: String) {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(q as CFDictionary)
    }
}


// ==========================================================================
//  SXKC/Core/MapGeo.swift  ——  坐标换算（WGS-84 → GCJ-02）
// ==========================================================================

//
//  MapGeo.swift
//  1.36：坐标系校正（WGS-84 → GCJ-02）
//
//  为什么需要它：车机上报的是 GPS 原始坐标（WGS-84），而中国大陆的苹果地图
//  （MapKit 底层用的就是高德数据）用的是 GCJ-02，也就是俗称的火星坐标。
//  把一个 WGS-84 的点直接丢进 MKMapView，会稳定偏 300~700 米 —— 这就是
//  1.35 地图页车标跟原版对不上的原因。
//
//  原版 iOS 包（顺心控车 1.0.6）的主二进制里能直接找到这套算法的常量：
//  6378245.0、-0.006693421622965943、72.004、137.8347、0.8293、55.8271、
//  -105.0 —— 说明它自己也在 App 内做了一次换算，只是没写在界面上。
//
//  同一个换算还必须用在逆地理上：高德 regeo 接口默认按 GCJ-02 解释传进去的
//  经纬度，灌原始 GPS 坐标等于问了一个偏 500 米的路口，地名会「大致对、细看不对」。
//

import Foundation
import CoreLocation

enum MapGeo {

    // MARK: 常量（克拉索夫斯基椭球，GCJ-02 算法规定值）

    private static let a = 6378245.0
    private static let ee = 0.00669342162296594323
    private static let pi = 3.1415926535897932384626

    // MARK: 开关

    /// 是否开启校正，默认开。
    ///
    /// 留这个开关只有一个用途：万一某台车机给出的本来就是 GCJ-02（个别平台会
    /// 在入库时先转一次），校正后反而偏，可以在隐藏设置里关掉，不用等我发新版。
    static var fixOn: Bool {
        return Store.shared.flag(StoreKey.coordFix, true)
    }

    // MARK: 对外

    /// 把「车机给的坐标 / 手机定位」换成地图能直接用的坐标。
    /// 开关关掉时原样返回，所有调用点都不用自己判断。
    static func display(lat: Double, lng: Double) -> CLLocationCoordinate2D {
        guard fixOn else { return CLLocationCoordinate2D(latitude: lat, longitude: lng) }
        return wgs2gcj(lat: lat, lng: lng)
    }

    static func display(_ c: CLLocationCoordinate2D) -> CLLocationCoordinate2D {
        return display(lat: c.latitude, lng: c.longitude)
    }

    /// 国内用的「输入经纬度 → 地图点」。境外原样返回（算法只在国境内有意义）。
    static func wgs2gcj(lat: Double, lng: Double) -> CLLocationCoordinate2D {
        guard lat.isFinite, lng.isFinite, inChina(lat: lat, lng: lng) else {
            return CLLocationCoordinate2D(latitude: lat, longitude: lng)
        }
        var dLat = transformLat(lng - 105.0, lat - 35.0)
        var dLng = transformLng(lng - 105.0, lat - 35.0)

        let radLat = lat / 180.0 * pi
        var magic = sin(radLat)
        magic = 1 - ee * magic * magic
        let sqrtMagic = sqrt(magic)

        dLat = (dLat * 180.0) / ((a * (1 - ee)) / (magic * sqrtMagic) * pi)
        dLng = (dLng * 180.0) / (a / sqrtMagic * cos(radLat) * pi)
        return CLLocationCoordinate2D(latitude: lat + dLat, longitude: lng + dLng)
    }

    /// 反向：GCJ-02 → WGS-84。
    ///
    /// 正算没有闭式反函数，用定点迭代逼近。迭代 3 次残差已在 0.1 米以内，
    /// 对「显示」和「判距」都够用。
    static func gcj2wgs(lat: Double, lng: Double) -> CLLocationCoordinate2D {
        guard lat.isFinite, lng.isFinite, inChina(lat: lat, lng: lng) else {
            return CLLocationCoordinate2D(latitude: lat, longitude: lng)
        }
        var wLat = lat
        var wLng = lng
        for _ in 0..<3 {
            let g = wgs2gcj(lat: wLat, lng: wLng)
            wLat += lat - g.latitude
            wLng += lng - g.longitude
        }
        return CLLocationCoordinate2D(latitude: wLat, longitude: wLng)
    }

    /// 粗糙但够用的国境判断：矩形框。框外（日韩、东南亚一部分）不换算。
    static func inChina(lat: Double, lng: Double) -> Bool {
        return lng > 73.66 && lng < 135.05 && lat > 3.86 && lat < 53.55
    }

    // MARK: 算法内部

    private static func transformLat(_ x: Double, _ y: Double) -> Double {
        var ret = -100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * sqrt(abs(x))
        ret += (20.0 * sin(6.0 * x * pi) + 20.0 * sin(2.0 * x * pi)) * 2.0 / 3.0
        ret += (20.0 * sin(y * pi) + 40.0 * sin(y / 3.0 * pi)) * 2.0 / 3.0
        ret += (160.0 * sin(y / 12.0 * pi) + 320.0 * sin(y * pi / 30.0)) * 2.0 / 3.0
        return ret
    }

    private static func transformLng(_ x: Double, _ y: Double) -> Double {
        var ret = 300.0 + x + 2.0 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * sqrt(abs(x))
        ret += (20.0 * sin(6.0 * x * pi) + 20.0 * sin(2.0 * x * pi)) * 2.0 / 3.0
        ret += (20.0 * sin(x * pi) + 40.0 * sin(x / 3.0 * pi)) * 2.0 / 3.0
        ret += (150.0 * sin(x / 12.0 * pi) + 300.0 * sin(x / 30.0 * pi)) * 2.0 / 3.0
        return ret
    }
}


// ==========================================================================
//  SXKC/Core/Notify.swift  ——  通知（门没关好的强提醒在这里）
// ==========================================================================

/// 自动动作的「声音与手感」。
///
/// 对应 Android 的 `Notify.java`。三个场景、三种处理：
/// - **自动锁车成功** → 一条本地通知「已自动锁车 · 距车 42 米」。安静，事后能查；
/// - **开锁成功** → 只轻震一下（UIImpactFeedbackGenerator），不弹通知；
/// - **自动锁车连续 3 次失败** → 强提醒 + 「手动锁车」按钮，点一下就在后台锁。
///
/// 为什么必须有：之前自动锁车完全静默，车锁了、手机在兜里，用户只能回头看车灯。
/// 特斯拉 2026 年那次「人在五楼、车没锁、后备箱被偷」的案子，问题不只是没锁，
/// 还在于车主**一直以为锁了** —— 没有任何反馈。
final class Notify: NSObject {

    static let shared = Notify()

    /// 通知里的「手动锁车」动作标识
    static let actionManualLock = "SXKC_MANUAL_LOCK"
    /// 通知分类：带「手动锁车」按钮
    static let catLockFailed = "SXKC_LOCK_FAILED"
    /// 通知分类：门没关好所以没锁车，带「仍然锁车」按钮
    static let catDoorOpen = "SXKC_DOOR_OPEN"

    private var asked = false

    private override init() {
        super.init()
    }

    /// 注册分类 + 申请权限。重复调用无副作用。
    func setup() {
        let center = UNUserNotificationCenter.current()
        let lock = UNNotificationAction(identifier: Notify.actionManualLock,
                                        title: "手动锁车",
                                        options: [.foreground])
        let cat = UNNotificationCategory(identifier: Notify.catLockFailed,
                                         actions: [lock],
                                         intentIdentifiers: [],
                                         options: [])
        let still = UNNotificationAction(identifier: Notify.actionManualLock,
                                         title: "仍然锁车",
                                         options: [.foreground])
        let cat2 = UNNotificationCategory(identifier: Notify.catDoorOpen,
                                          actions: [still],
                                          intentIdentifiers: [],
                                          options: [])
        center.setNotificationCategories([cat, cat2])

        if asked { return }
        asked = true
        center.requestAuthorization(options: [.alert, .sound, .badge]) { ok, err in
            if !ok {
                // 拿不到权限不是错误路径：后面的 notify 会静默失败，功能本身照常
                AutoEngine.shared.log("⚠ 通知未授权，自动锁车不会有提醒（可在系统设置里打开）")
            }
            if let e = err {
                AutoEngine.shared.log("⚠ 通知授权异常：\(e.localizedDescription)")
            }
        }
    }

    /// 车门 / 锁车 / 启动的状态变化（1.64）。
    ///
    /// 与自动锁车 / 围栏那些「动作结果」不同，这里是**车辆自己变了**：
    /// 有人拉开车门、车自己上锁、车辆被启动…… 原版 `SendTcpStatus.checkStatus`
    /// 对比 `lockst/eng/trunk/dorst/...` 就是干这个的。
    /// 每条用独立 id，连续变化（开门 → 关门）不会被上一条覆盖。
    /// - Parameter sound: 只给真正需要人注意的变化出声（开门 / 启动）；上锁、关好、熄火静音。
    @discardableResult
    func carChanged(title: String, body: String, sound: Bool) -> Bool {
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        c.sound = sound ? .default : nil
        post(id: "sxkc.change." + UUID().uuidString, content: c)
        return true
    }

    /// 自动锁车成功。
    /// - Parameter distText: 例如「距车 42 米」；算不出距离时传空串
    @discardableResult
    func autoLocked(distText: String) -> Bool {
        let c = UNMutableNotificationContent()
        c.title = "已自动锁车"
        c.body = distText.isEmpty ? "车辆已上锁" : distText
        // 不设 sound：锁车是"应该发生的事"，出声反而吵
        c.sound = nil
        post(id: "sxkc.auto.locked", content: c)
        return true
    }

    /// 电子围栏越界（1.43）。
    ///
    /// 原版是**车机自己判**、越界后服务端推 `ActionMapWarn`，所以 App 没开也报警。
    /// 我们没有长连接，只能退一步：App 在前台时每 60 秒拿车的上报位置判一次。
    /// 这条通知就是那一轮的产物 —— 人退到后台就停，日志里会写清楚。
    @discardableResult
    func fenceAlert(title: String, body: String) -> Bool {
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        c.sound = .default
        // 每条用独立 id：围栏可能连着触发多次，不能被上一条覆盖掉
        post(id: "sxkc.fence." + UUID().uuidString, content: c)
        return true
    }

    /// 小电池电压偏低（1.32）。
    ///
    /// 不带「点这里做什么」：这不是能远程解决的事，推它是为了让人下次上车前有准备，
    /// 别在停车场才发现打不着火。冷却 6 小时由调用方控制。
    @discardableResult
    func batteryLow(volt: Double) -> Bool {
        let c = UNMutableNotificationContent()
        c.title = "小电池电压偏低"
        c.body = String(format: "当前 %.1fV，低于 10.8V。长时间停放可能打不着火，建议着车充一会儿。", volt)
        c.sound = .default
        post(id: "sxkc.battery.low", content: c)
        return true
    }

    /// 自动锁车连续失败 —— 唯一需要人当场介入的情形。
    @discardableResult
    func lockFailed(why: String) -> Bool {
        let c = UNMutableNotificationContent()
        c.title = "车还没锁上"
        c.body = "连续 3 次自动锁车都没成功，点「手动锁车」立刻再试一次"
        c.sound = .default
        c.categoryIdentifier = Notify.catLockFailed
        post(id: "sxkc.auto.lockfailed", content: c)
        return true
    }

    /// 门没关好，所以这次没有下发锁车指令。
    ///
    /// 和「锁车失败」并列但性质不同：失败是发了指令车没应，
    /// 这里是**我们主动没发**，因为门开着锁了也不算数。
    /// 通知上给「仍然锁车」：有时候人就是想先把车锁上再去关门，不能被判断卡住。
    @discardableResult
    func doorBlocked() -> Bool {
        // 1.22 起不再区分尾箱：这台车机不区分哪一扇门，任一门开都是低 4 位全 1
        let what = "有车门没关好"
        let c = UNMutableNotificationContent()
        c.title = "\(what)，没有自动锁车"
        c.body = "门开着锁了也等于没锁。关好门会自动补锁；想现在就锁，点「仍然锁车」。"
        c.sound = .default
        c.categoryIdentifier = Notify.catDoorOpen
        post(id: "sxkc.auto.dooropen", content: c)
        return true
    }

    /// 指令发出去了，但 20 秒内车机状态一次都没翻转。
    ///
    /// 1.22 新增。以前这种情况只往日志里写一行「无法确认」，界面继续显示「已锁车」——
    /// 明明没确认，却像个成功。现在必须让人知道「这一笔没算数」。
    func lockUnconfirmed(distText: String) -> Bool {
        let c = UNMutableNotificationContent()
        c.title = "锁车没能确认"
        c.body = distText.isEmpty
            ? "平台已受理，但 20 秒内车机状态没变化，很可能指令还在队列里。请确认一下车锁了没。"
            : "平台已受理，但 20 秒内车机状态没变化（\(distText)）。请确认一下车锁了没。"
        c.sound = .default
        c.categoryIdentifier = Notify.catDoorOpen
        post(id: "sxkc.auto.lockunconfirmed", content: c)
        return true
    }

    /// 门关好了就把那条「没锁车」撤掉，否则会一直挂在通知中心里
    func clearDoorBlocked() {
        UNUserNotificationCenter.current()
            .removeDeliveredNotifications(withIdentifiers: ["sxkc.auto.dooropen"])
        UNUserNotificationCenter.current()
            .removePendingNotificationRequests(withIdentifiers: ["sxkc.auto.dooropen"])
    }

    /// 锁上之后把失败通知撤掉，免得留在通知中心误导
    func clearLockFailed() {
        UNUserNotificationCenter.current()
            .removeDeliveredNotifications(withIdentifiers: ["sxkc.auto.lockfailed"])
        UNUserNotificationCenter.current()
            .removePendingNotificationRequests(withIdentifiers: ["sxkc.auto.lockfailed"])
    }

    /// 开锁成功：只给手感。`UIImpactFeedbackGenerator` 在主线程用，且要 prepare 才跟手
    func unlockTick() {
        let g = UIImpactFeedbackGenerator(style: .light)
        g.prepare()
        g.impactOccurred()
    }

    /// 手动操作失败：更轻的一下，不打扰
    func failTick() {
        let g = UINotificationFeedbackGenerator()
        g.notificationOccurred(.warning)
    }

    /// 1.93：B 账号（菱菱邦 / 52Car 云端）充电全流程提醒
    /// —— 开始充电 / 电量到 80%、90% / 充满 / 充电停止（含异常停止）。
    /// 跟随「通知与震动」总开关：关掉就只写日志不打扰。
    @discardableResult
    func chargeEvent(title: String, body: String) -> Bool {
        guard Store.shared.notifyEnabled else { return false }
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        c.sound = .default
        // 每条独立 id：一次充电可能连发好几条（开始 → 80% → 90% → 充满 → 停止），不能互相覆盖
        post(id: "sxkc.charge." + UUID().uuidString, content: c)
        return true
    }

    // MARK: - 内部

    private func post(id: String, content: UNMutableNotificationContent) {
        let req = UNNotificationRequest(identifier: id, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req) { err in
            if let e = err {
                AutoEngine.shared.log("⚠ 通知发送失败：\(e.localizedDescription)")
            }
        }
    }
}


// ==========================================================================
//  SXKC/Core/Cards.swift  ——  卡片顺序与隐藏
// ==========================================================================

/// 主界面卡片的身份。顺序与「显示 / 隐藏」存在本地，改完立刻生效。
///
/// 1.59 重排后主页只留三张高频卡（状态 / 手动控车 / 自动模式）；
/// 原先的定位、洗车、统计、距离与延时、运行日志、账号都移进了「设置」页，
/// 不再属于主页卡片。
enum CardID: String, CaseIterable {
    case status    // 车辆状态
    case actions   // 手动控车
    case auto      // 自动模式

    var title: String {
        switch self {
        case .status:  return "车辆状态"
        case .actions: return "手动控车"
        case .auto:    return "自动模式"
        }
    }

    /// 一句话说明，排序页里给人看，避免只看标题不知道那张卡是干嘛的
    var hint: String {
        switch self {
        case .status:  return "锁车状态、蓝牙信号、与车的距离"
        case .actions: return "开锁 / 锁车 / 启动 / 熄火 / 网络备用"
        case .auto:    return "自动模式总开关与状态（细项在设置页）"
        }
    }
}

enum Cards {
    private static let kOrder = "card_order"
    private static let kHidden = "card_hidden"

    private static var d: UserDefaults { UserDefaults.standard }

    /// 当前顺序。存的是逗号分隔的 rawValue。
    ///
    /// 读取时做两件事：丢掉已经不存在的 id（版本升级删过卡片时），
    /// 把新加的卡片补到末尾。这样老数据永远不会让界面漏卡或崩。
    static var order: [CardID] {
        get {
            var out: [CardID] = []
            let raw = d.string(forKey: kOrder) ?? ""
            for p in raw.split(separator: ",") {
                if let c = CardID(rawValue: String(p)), !out.contains(c) {
                    out.append(c)
                }
            }
            for c in CardID.allCases where !out.contains(c) {
                out.append(c)
            }
            return out
        }
        set {
            d.set(newValue.map { $0.rawValue }.joined(separator: ","), forKey: kOrder)
        }
    }

    static var hidden: Set<String> {
        get {
            let raw = d.string(forKey: kHidden) ?? ""
            return Set(raw.split(separator: ",").map { String($0) })
        }
        set {
            d.set(newValue.sorted().joined(separator: ","), forKey: kHidden)
        }
    }

    static func isHidden(_ c: CardID) -> Bool {
        return hidden.contains(c.rawValue)
    }

    /// 主界面真正要渲染的卡片，顺序已排好、隐藏的已剔除
    static var visible: [CardID] {
        return order.filter { !isHidden($0) }
    }

    /// 至少留一张。全关掉主界面就是一片空白，用户会以为 App 坏了。
    static func canHide(_ c: CardID) -> Bool {
        if isHidden(c) { return true }
        return visible.count > 1
    }

    static func reset() {
        d.removeObject(forKey: kOrder)
        d.removeObject(forKey: kHidden)
    }
}


// ==========================================================================
//  SXKC/Net/CarAPI.swift  ——  网络协议
// ==========================================================================

// MARK: - 极简 JSON 构造器（保持字段顺序）

enum JV {
    case s(String)
    case raw(String)

    var text: String {
        switch self {
        case .s(let v): return "\"" + JEsc.escape(v) + "\""
        case .raw(let v): return v
        }
    }
}

enum JEsc {
    static func escape(_ s: String) -> String {
        var b = ""
        b.reserveCapacity(s.count + 8)
        for scalar in s.unicodeScalars {
            switch scalar {
            case "\"": b += "\\\""
            case "\\": b += "\\\\"
            case "\n": b += "\\n"
            case "\r": b += "\\r"
            case "\t": b += "\\t"
            default:
                if scalar.value < 0x20 {
                    b += String(format: "\\u%04x", scalar.value)
                } else {
                    b.unicodeScalars.append(scalar)
                }
            }
        }
        return b
    }
}

enum JB {
    static func o(_ kv: [(String, JV)]) -> String {
        var b = "{"
        for (i, pair) in kv.enumerated() {
            if i > 0 { b += "," }
            b += "\"" + JEsc.escape(pair.0) + "\":" + pair.1.text
        }
        return b + "}"
    }
}

// MARK: - 会话

/// 登录 / 查状态 / 下发指令。
///
/// 关键约束（实测得出）：
/// - distribute 必须是 sxkc，否则 SE1004 账号不存在
/// - chnl 固定 android，密码字段是 SHA1 大写
/// - 端口 3050（指令）、3010（状态推送）
///
/// iOS 版刻意保留 `chnl=android` 与 `build_model` 伪装的机型串：
/// 服务端按渠道做校验，改成 ios 会被拒。
final class CarAPI {

    static let HOST = "www.zxy268.com"
    static let PORT: UInt16 = 3050
    /// 状态推送端口。原版 `Server._portst = 3010`，`_portst2 = _portst + 1 = 3011`，
    /// 而 `SendTcpStatus.send()` 用的是 `getPortStatus2()` —— 也就是 **3011**。
    /// 实测 3010 连上即被服务端断开，3011 才能订阅成功。
    static let PORT_PUSH: UInt16 = 3011
    static let DISTRIBUTE = "sxkc"
    static let CHNL = "android"
    static let VER = "1.0"
    static let AVER = "1.3.3"
    static let CLI_KEY = "android-070466c235ec281d"

    static let CODE_LOGIN = "10001003"

    /// 203100 = 查设备状态。
    /// 取证：原版 `SendAction.queryDevStForce()` 里
    /// `callAction("actions.device.203100", -1, "")`，无参数、立即发。
    static let CODE_STATUS = "203100"

    /// 203101 = 普通查设备状态（读平台缓存）。
    /// 取证：原版 `SendAction.queryDevSt()` 里
    /// `callAction("actions.device.203101", -1, "")`。
    static let CODE_STATUS_CACHE = "203101"

    /// 303598 = 让车机**现在上报一次**。
    ///
    /// 取证：原版 `TrackFlowController$MyOnDelay.onTimer()` 里
    /// `callAction("actions.device.303598", 60000, "")`
    /// ＋ `callAction("actions.device.203100", 1900, "")`。
    /// 即「每 60 秒叫车机报一次，1.9 秒后读结果」—— 这就是原版实时追踪。
    ///
    /// 1.41 订正：这里以前是 `303505`，那个码在原版 1.0.6 的包里
    /// **一次都没出现**（145 MB 反编译文本 grep 计数 0），是早期猜的。
    /// 服务端收到未知 txncode 只会丢掉，所以「点了刷新、车机没反应」是必然的。
    static let CODE_REPORT_NOW = "303598"
    static let CODE_LOCK = "303110"
    static let CODE_UNLOCK = "303115"
    /// 一键启动 / 熄火。实车抓包得来：303120 = 启动，303125 = 熄火
    static let CODE_START = "303120"
    static let CODE_STOP = "303125"

    /// 1.40：历史轨迹（只读）。
    /// 从原版安卓 `HistoryController.onQueryHis(JJ)` 反编译得来：
    /// 请求体是 tid + bgdt/eddt/bgsdt/edsdt 四个**秒**数，
    /// eddt = bgdt + 86400（正好一天），bgsdt/edsdt 与 bgdt/eddt 同值。
    /// 响应在 body.rows 里，每个点纬度在 `t`、经度在 `g`。
    /// 这条只查不写，发错了也不会动车。
    static let CODE_HISTORY = "901011"
    /// 2.47：历史轨迹「按条行程列表」（只读）。原版 mapHistoryList.xml 里
    /// tripqry = actions.report.901010 —— 点某天拉出那一天的**一串行程**，
    /// 每条带起止时间/坐标/地址、起止里程表读数、本段里程 trip、最高速 top。
    /// 服务端直接算好给的，不需要客户端本地用电压+静止阈值去硬切。
    static let CODE_TRIPS = "901010"

    var uid = ""
    var ssk = ""
    var tid = ""
    var btkey = ""
    var devName = ""
    var user = ""
    var expire: Int64 = 0
    var lastReport: Car?

    private var seq = 1
    /// 保护 seq 的互斥锁。
    /// 注意：**不能叫 `lock`** —— 下面有 `func lock()`（锁车指令），
    /// Swift 不允许同一个类型里属性和方法同名（invalid redeclaration）。
    private let mutex = NSLock()

    var hasSession: Bool {
        return !ssk.isEmpty && !tid.isEmpty
    }

    // MARK: 时间格式

    static func fmt(_ pattern: String, _ date: Date = Date()) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone.current
        f.dateFormat = pattern
        return f.string(from: date)
    }

    static func nowMs() -> Int64 {
        return Int64(Date().timeIntervalSince1970 * 1000)
    }

    private func ssn() -> String {
        mutex.lock()
        seq = (seq + 1) % 10000
        let s = seq
        mutex.unlock()
        return uid + CarAPI.fmt("HHmmss") + String(format: "%04d", s)
    }

    private func sysHead(_ code: String) -> String {
        let now = Date()
        return JB.o([
            ("ver", .s(CarAPI.VER)),
            ("code", .s(code)),
            ("consumer_ssn", .s(ssn())),
            ("trans_date", .s(CarAPI.fmt("yyyyMMdd", now))),
            ("trans_time", .s(CarAPI.fmt("HHmmss", now))),
            ("chnl", .s(CarAPI.CHNL)),
            ("build_make", .s("Xiaomi")),
            ("build_model", .s("M2012K11AC")),
            ("build_release", .s("13")),
            ("distribute", .s(CarAPI.DISTRIBUTE)),
            ("aver", .s(CarAPI.AVER)),
            ("version", .s(CarAPI.AVER))
        ])
    }

    private func appHead(_ useSsk: String, _ useTid: String) -> String {
        return JB.o([
            ("lang", .s("cn")),
            ("ssk", .s(useSsk)),
            ("tid", .s(useTid)),
            ("uid", .s(uid))
        ])
    }

    // MARK: 登录

    /// - Parameter passHash: 明文密码的 SHA1 大写
    func login(name: String, passHash: String) throws {
        let now = Date()
        let head = JB.o([
            ("ver", .s(CarAPI.VER)),
            ("code", .s(CarAPI.CODE_LOGIN)),
            ("consumer_ssn", .s(CarAPI.fmt("HHmmss", now) + "0001")),
            ("trans_date", .s(CarAPI.fmt("yyyyMMdd", now))),
            ("trans_time", .s(CarAPI.fmt("HHmmss", now))),
            ("chnl", .s(CarAPI.CHNL)),
            ("build_make", .s("Xiaomi")),
            ("build_model", .s("M2012K11AC")),
            ("build_release", .s("13")),
            ("distribute", .s(CarAPI.DISTRIBUTE)),
            ("version", .s(CarAPI.AVER))
        ])
        let body = JB.o([
            ("name", .s(name)),
            ("paswd", .s(passHash)),
            ("timezone", .s("8")),
            ("pushid", .s("")),
            ("pushchnl", .s("")),
            ("cli_key", .s(CarAPI.CLI_KEY))
        ])
        let req = JB.o([
            ("sys_head", .raw(head)),
            ("app_head", .raw(appHead(CarAPI.CLI_KEY, ""))),
            ("body", .raw(body))
        ])

        let text = try NetClient.call(req, host: CarAPI.HOST, port: CarAPI.PORT)
        guard let data = text.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw IllegalState("登录响应不是合法 JSON")
        }
        let sh = root["sys_head"] as? [String: Any]
        let status = (sh?["status"] as? String) ?? ""
        guard status == "S" else {
            let code = (sh?["ret_code"] as? String) ?? "?"
            let msg = (sh?["ret_msg"] as? String) ?? String(text.prefix(120))
            throw IllegalState("登录失败 \(code) \(msg)")
        }
        guard let b = root["body"] as? [String: Any] else {
            throw IllegalState("登录响应缺少 body")
        }
        uid = (b["uid"] as? String) ?? ""
        ssk = (b["ssk"] as? String) ?? ""
        user = name

        if let devs = b["dev"] as? [[String: Any]], let d = devs.first {
            tid = (d["tid"] as? String) ?? ""
            btkey = (d["btkey"] as? String) ?? ""
            devName = (d["dev_name"] as? String) ?? ""
            expire = CarAPI.parseLong((d["expire_date"] as? String) ?? "", 0)
            if let lloc = d["lloc"] as? [String: Any] {
                lastReport = CarAPI.parseCar(lloc, CarAPI.parseLong((lloc["tdt"] as? String) ?? "", 0) * 1000)
            }
        }
    }

    // MARK: 指令

    struct Resp {
        var ok = false
        var code = ""
        var msg = ""
        var raw = ""
        var json: [String: Any]?
    }

    func send(_ code: String, bodyJson: String = "{}", ioTimeoutSec: Int = 40) throws -> Resp {
        let req = JB.o([
            ("sys_head", .raw(sysHead(code))),
            ("app_head", .raw(appHead(ssk, tid))),
            ("body", .raw(bodyJson))
        ])
        let text = try NetClient.call(req, host: CarAPI.HOST, port: CarAPI.PORT,
                                      ioTimeoutSec: ioTimeoutSec)
        var r = Resp()
        r.raw = text
        guard let data = text.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            r.ok = false
            r.msg = "响应解析失败"
            return r
        }
        r.json = root
        if let sh = root["sys_head"] as? [String: Any] {
            r.code = (sh["ret_code"] as? String) ?? ""
            r.msg = (sh["ret_msg"] as? String) ?? ""
            r.ok = ((sh["status"] as? String) ?? "") == "S" || r.code == "000000"
        }
        return r
    }

    func lock() throws -> Resp { return try send(CarAPI.CODE_LOCK) }
    func unlock() throws -> Resp { return try send(CarAPI.CODE_UNLOCK) }
    /// 303598：原版实时追踪每 60 秒顺手发的那条（`TrackFlowController$MyOnDelay.onTimer`）。
    ///
    /// **1.47 起 App 里不再调用它**，留着是为了以后抓包对照。原因：
    /// 1.45 在车上连测三轮，车机上报节奏（通电 46 秒 / 停车 183 秒）一次都没被
    /// 这条指令提前，`rdt`（车机应答时间）也没动过 —— 它不会让车机额外报一次。
    /// 真正让位置实时的是 3011 端口的状态订阅（见 `PushLink`）。
    ///
    /// 另外注意：`30*` 是控制类，服务端会挂起等车机回执，车机休眠时 65 秒都不回，
    /// 所以以前拿它当「刷新」用，等于每次白挂一条连接。
    func reportNow() throws -> Resp {
        return try send(CarAPI.CODE_REPORT_NOW, ioTimeoutSec: 65)
    }
    /// 一键启动（远程着车）。走网络，不需要蓝牙在附近。
    ///
    /// 1.46 实测订正（23:20 在你这台 G8001 上验证过）：
    /// 以前这里发的是**空 body**，服务端照样回 `status=S / 操作成功`，
    /// 但车机那边一点动静都没有（`rdt` 不动、`vst` 不变、电压还是 14.0V）。
    /// 换成 `{"tid":…,"starttime":"0"}` 之后：熄火 10 秒内 `vst` 从 `38A0` 变 `20A0`、
    /// 电压 140→131；启动 12 秒内回到 `38A0` / 140。所以 `starttime` 不是可选项，
    /// 少了它服务端只「受理」不下发 —— 这正是「一键启动/熄火点了没反应」的根因。
    func startEngine() throws -> Resp { return try engineCmd(CarAPI.CODE_START) }
    /// 熄火（同样必须带 starttime）
    func stopEngine() throws -> Resp { return try engineCmd(CarAPI.CODE_STOP) }

    /// 启动 / 熄火共用：body 必须带 tid + starttime。
    /// 启动的回包会多一个 `rspcode:203105`，那只是「结果去 203105 查」的提示，
    /// 真正成没成只能看 `vst` 的 ACC / 启动（READY）位，别拿 status=S 当成功。
    private func engineCmd(_ code: String) throws -> Resp {
        return try send(code, bodyJson: JB.o([("tid", .s(tid)), ("starttime", .s("0"))]))
    }

    // MARK: 状态

    /// 查车辆状态。服务端 JSON 有重复键（speed 出现两次），解析失败时走宽松兜底。
    func status() -> Car? {
        do {
            let r = try send(CarAPI.CODE_STATUS, bodyJson: JB.o([("tid", .s(tid))]))
            return CarAPI.parseStatusText(r.raw, r.json)
        } catch {
            return nil
        }
    }

    /// 常驻连接（1.46）用的完整报文：一次查询的全部字节，交给 `NetConn.send` 直接发。
    /// 单独抽出来是为了让「轮询」不必每次重新登录 —— 省下的是两次往返。
    func statusRequestJson() -> String {
        return JB.o([
            ("sys_head", .raw(sysHead(CarAPI.CODE_STATUS))),
            ("app_head", .raw(appHead(ssk, tid))),
            ("body", .raw(JB.o([("tid", .s(tid))])))
        ])
    }

    /// 推送订阅报文（1.47）。原版 `SendTcpStatus.send()` → `CmdBuilder.getTcp()`：
    /// 和 3050 的报文结构一样，但有两点不同 ——
    /// ① `app_head.ssk` 和 `app_head.uid` 被显式置成空串（`getTcp` 里 set("")）；
    /// ② 多一个 `app_head.timezone`。
    /// 服务端认的就是这条「我是查询，别回一次就关，有变化就推给我」。
    func statusSubscribeJson() -> String {
        return JB.o([
            ("sys_head", .raw(sysHead(CarAPI.CODE_STATUS))),
            ("app_head", .raw(JB.o([
                ("lang", .s("cn")),
                ("ssk", .s("")),
                ("tid", .s(tid)),
                ("uid", .s("")),
                ("timezone", .s("8"))
            ]))),
            ("body", .raw(JB.o([("tid", .s(tid))])))
        ])
    }

    /// 把 203100 的回包文本解析成 Car。抽成 static 是因为常驻连接那条路
    /// 拿到的就是裸文本，没有再包一层 Resp。
    static func parseStatusText(_ raw: String, _ json: [String: Any]? = nil) -> Car? {
        var root = json
        if root == nil, let data = raw.data(using: .utf8) {
            root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        }
        var c: Car?
        if let b = root?["body"] as? [String: Any] {
            // 车机联网时有些版本会把状态塞在 body.lloc 里
            let src = (b["lloc"] as? [String: Any]) ?? b
            if let vst = src["vst"] as? String, !vst.isEmpty {
                c = parseCar(src, nowMs())
            }
        }
        if c == nil && raw.contains("\"vst\"") {
            c = parseLoose(raw)
        }
        return c
    }

    // MARK: 历史轨迹（只读）

    /// 服务端回来的一个轨迹点。
    ///
    /// 1.42 实测（账号 15980005334，车机 30071067124 五菱 K-car）：
    /// `901011` 的 `body.rows` 每行是
    ///     {"u": 1794585600, "t": 24.82118, "g": 118.5854, "s": 15, "d": 100, "v": "140"}
    ///   u = unix **秒**（不是毫秒）、t = 纬度、g = 经度、s = 速度 KM/H、
    ///   d = 方向角、v = 电压（"140" = 14.0V）。
    /// 所以时间戳和速度都有，时长/均速/最高速可以真算，不用再显示「--」。
    struct HistoryPoint {
        var lat: Double
        var lng: Double
        var ts: Int64      // 毫秒；服务端给秒，这里乘过 1000
        var kph: Double
        var volt: Double   // 电压，单位 0.1V（服务端 `v`，125=12.5V）。0 表示老数据没有。
    }

    /// 取某一天的轨迹点。`dayStartSec` 是那天 0 点的 unix 秒。
    ///
    /// 只读查询：服务端不会因为这条指令去叫车机，也不会改任何配置。
    /// 响应里每个点的键是 `t`（纬度）/ `g`（经度），个别版本用 lat/lng，
    /// 两个都认。
    func historyPath(dayStartSec: Int64) throws -> [HistoryPoint] {
        let bg = String(dayStartSec)
        let ed = String(dayStartSec + 86400)
        let body = JB.o([
            ("tid", .s(tid)),
            ("bgdt", .s(bg)),
            ("eddt", .s(ed)),
            ("bgsdt", .s(bg)),
            ("edsdt", .s(ed))
        ])
        let r = try send(CarAPI.CODE_HISTORY, bodyJson: body)
        // 抛出来让调用方把 ret_code/ret_msg 记进运行日志 —— 服务端不认这条指令时，
        // 界面上只会看到「没有轨迹」，那就没法判断到底是没数据还是被拒了。
        if !r.ok {
            throw IllegalState("历史查询被拒 " + r.code + " " + r.msg)
        }
        guard let b = r.json?["body"] as? [String: Any] else { return [] }

        var rows: [[String: Any]] = []
        if let arr = b["rows"] as? [[String: Any]] {
            rows = arr
        } else if let dict = b["rows"] as? [String: Any] {
            // 有的接口把行按下标做键，按字符串排序拿回来
            for k in dict.keys.sorted() {
                if let o = dict[k] as? [String: Any] { rows.append(o) }
            }
        } else if let arr = b["rows"] as? [Any] {
            for o in arr {
                if let d = o as? [String: Any] { rows.append(d) }
            }
        }

        var out: [HistoryPoint] = []
        out.reserveCapacity(rows.count)
        for row in rows {
            // t/g 是原版用的键；lat/lng 是兜底，防止服务端换了字段名
            let la = CarAPI.num(row["t"]) ?? CarAPI.num(row["lat"])
            let ln = CarAPI.num(row["g"]) ?? CarAPI.num(row["lng"])
            guard let a = la, let o = ln else { continue }
            // 0,0 是没定位，画上去会是一条从非洲拉过来的线
            if a == 0 || o == 0 { continue }
            if abs(a) > 90 || abs(o) > 180 { continue }

            // u 是秒。兜底顺序：u → ts → time，都没有就记 0（老服务端）。
            let rawT = CarAPI.num(row["u"]) ?? CarAPI.num(row["ts"]) ?? CarAPI.num(row["time"]) ?? 0
            var ms: Int64 = 0
            if rawT > 0 {
                ms = rawT > 100_000_000_000 ? Int64(rawT) : Int64(rawT * 1000)
            }
            // s 是速度 KM/H
            let kph = CarAPI.num(row["s"]) ?? CarAPI.num(row["speed"]) ?? 0
            // v 是电压（0.1V 单位），点火时发电机充电 ~14V，熄火掉到 ~12.5V，
            // 这是判断「点火/熄火」、把一天切成一条条行程的关键。
            let volt = CarAPI.num(row["v"]) ?? CarAPI.num(row["volt"]) ?? 0
            out.append(HistoryPoint(lat: a, lng: o, ts: ms, kph: max(0, kph), volt: volt))
        }

        // 服务端按时间正序给，但有的版本倒序 —— 统一按时间排，
        // 没时间戳的就保持原顺序（不能全挤到 1970）。
        if out.contains(where: { $0.ts > 0 }) {
            out.sort { $0.ts < $1.ts }
        }
        return out
    }

    /// 一段服务端行程（901010 的 body.rows 每行）。字段已真机实测（2026-12-30）：
    ///   bgtdt/bgsdt/edtdt/edsdt = 起止时间（unix 秒，bg 系列是点火、ed 系列是熄火）
    ///   bglat/bglng/edlat/edlng = 起止坐标（度，WGS-84）
    ///   bgaddr/edaddr          = 起止地址（服务端逆地理好的，带 [POI 距离]）
    ///   bgdis/eddis            = 起止里程表读数（米，字符串，如 "64544091"）
    ///   trip                   = 本段里程（米，如 "10214" = 10.214 km）
    ///   top                    = 最高速（KM/H）
    ///   fuel                   = 油耗（电车为 0）
    /// 注意：原版不单独回「均速」「时长」，这两个由 trip / edsdt-bgsdt 算出来。
    struct HistoryTrip {
        var startSec: Int64     // 点火时刻（bgtdt，优先 bgsdt）
        var endSec: Int64       // 熄火时刻（edtdt，优先 edsdt）
        var startLat: Double
        var startLng: Double
        var endLat: Double
        var endLng: Double
        var startAddr: String
        var endAddr: String
        var odoStart: Double    // 起步里程表读数（米）
        var odoEnd: Double      // 止点里程表读数（米）
        var km: Double          // 本段里程（米 → 公里）
        var topKph: Double      // 最高速 KM/H
    }

    /// 取某一天的**行程列表**（901010）。`dayStartSec` 是那天 0 点的 unix 秒。
    ///
    /// 只读查询，不会叫车机、不改配置。返回服务端切好的、按时间正序的一段段行程。
    /// 这是「和原版数据匹配」的唯一正确来源 —— 原版列表里那条条行程的里程/最高速/
    /// 起止地址，都是这个接口直接给的，不是客户端拿原始点重算的。
    func historyTrips(dayStartSec: Int64) throws -> [HistoryTrip] {
        let bg = String(dayStartSec)
        let ed = String(dayStartSec + 86400)
        let body = JB.o([
            ("tid", .s(tid)),
            ("bgdt", .s(bg)),
            ("eddt", .s(ed))
        ])
        let r = try send(CarAPI.CODE_TRIPS, bodyJson: body)
        if !r.ok {
            throw IllegalState("行程查询被拒 " + r.code + " " + r.msg)
        }
        guard let b = r.json?["body"] as? [String: Any] else { return [] }

        var rows: [[String: Any]] = []
        if let arr = b["rows"] as? [[String: Any]] {
            rows = arr
        } else if let dict = b["rows"] as? [String: Any] {
            for k in dict.keys.sorted() {
                if let o = dict[k] as? [String: Any] { rows.append(o) }
            }
        } else if let arr = b["rows"] as? [Any] {
            for o in arr {
                if let d = o as? [String: Any] { rows.append(d) }
            }
        }

        var out: [HistoryTrip] = []
        out.reserveCapacity(rows.count)
        for row in rows {
            // 起止时间：edtdt/bgtdt 是「点火/熄火」的完整时刻，bgsdt/edsdt 近似同值。
            // 优先 edtdt/bgtdt（更精确），缺失退回 edsdt/bgsdt。
            let startSec = CarAPI.num(row["bgtdt"]) ?? CarAPI.num(row["bgsdt"]) ?? 0
            let endSec = CarAPI.num(row["edtdt"]) ?? CarAPI.num(row["edsdt"]) ?? 0
            guard startSec > 0, endSec > 0 else { continue }

            let slat = CarAPI.num(row["bglat"]) ?? 0
            let slng = CarAPI.num(row["bglng"]) ?? 0
            let elat = CarAPI.num(row["edlat"]) ?? 0
            let elng = CarAPI.num(row["edlng"]) ?? 0

            let t = HistoryTrip(
                startSec: Int64(startSec),
                endSec: Int64(endSec),
                startLat: slat,
                startLng: slng,
                endLat: elat,
                endLng: elng,
                startAddr: (row["bgaddr"] as? String) ?? "",
                endAddr: (row["edaddr"] as? String) ?? "",
                odoStart: CarAPI.num(row["bgdis"]) ?? 0,
                odoEnd: CarAPI.num(row["eddis"]) ?? 0,
                km: (CarAPI.num(row["trip"]) ?? 0) / 1000.0,
                topKph: CarAPI.num(row["top"]) ?? 0)
            out.append(t)
        }

        // 服务端正序给，保险起见按开始时间再排一次。
        out.sort { $0.startSec < $1.startSec }
        return out
    }

    /// JSON 里的数字可能是 Double / Int / 字符串三种，统一取出来。
    static func num(_ any: Any?) -> Double? {
        if let d = any as? Double { return d }
        if let i = any as? Int { return Double(i) }
        if let n = any as? NSNumber { return n.doubleValue }
        if let s = any as? String { return Double(s) }
        return nil
    }

    static func parseCar(_ o: [String: Any], _ fetchedAt: Int64) -> Car {
        var c = Car()
        c.vst = (o["vst"] as? String) ?? ""
        c.lat = (o["lat"] as? String) ?? ""
        c.lng = (o["lng"] as? String) ?? ""
        c.volt = (o["volt"] as? String) ?? ""
        c.temp = (o["temp"] as? String) ?? ""
        c.speed = (o["speed"] as? String) ?? ""
        c.power = (o["power"] as? String) ?? ""
        c.mileage = (o["mileage"] as? String) ?? ""
        c.tdt = parseLong((o["tdt"] as? String) ?? "", 0)
        c.sdt = parseLong((o["sdt"] as? String) ?? "", 0)
        // 1.64：方向角 / 车机网络状态（原版 comm_ext.js：dir 0~359；
        // gsmol 不是信号格：1 = 在线，2 = 在线但到期，0 = 离线）
        c.dir = Int(num(o["dir"]) ?? -1)
        c.gsmol = Int(num(o["gsmol"]) ?? -1)
        finish(&c, fetchedAt)
        return c
    }

    /// 键重复时退化为按字段抽取（取最后一次出现）
    static func parseLoose(_ raw: String) -> Car {
        var c = Car()
        c.vst = lastOf(raw, "vst")
        c.lat = lastOf(raw, "lat")
        c.lng = lastOf(raw, "lng")
        c.volt = lastOf(raw, "volt")
        c.temp = lastOf(raw, "temp")
        c.speed = lastOf(raw, "speed")
        c.power = lastOf(raw, "power")
        c.mileage = lastOf(raw, "mileage")
        c.tdt = parseLong(lastOf(raw, "tdt"), 0)
        c.sdt = parseLong(lastOf(raw, "sdt"), 0)
        c.dir = Int(parseLong(lastOf(raw, "dir"), -1))
        c.gsmol = Int(parseLong(lastOf(raw, "gsmol"), -1))
        finish(&c, nowMs())
        return c
    }

    static func lastOf(_ raw: String, _ key: String) -> String {
        let pat = "\"" + key + "\""
        guard let r = raw.range(of: pat, options: .backwards) else { return "" }
        var i = r.upperBound
        while i < raw.endIndex && raw[i] != ":" { i = raw.index(after: i) }
        guard i < raw.endIndex else { return "" }
        i = raw.index(after: i)
        while i < raw.endIndex && raw[i].isWhitespace { i = raw.index(after: i) }
        guard i < raw.endIndex else { return "" }
        if raw[i] == "\"" {
            let start = raw.index(after: i)
            guard let end = raw[start...].firstIndex(of: "\"") else { return "" }
            return String(raw[start..<end])
        }
        var end = i
        let stops: Set<Character> = [",", "}", "\"", "]", " ", "\t", "\r", "\n"]
        while end < raw.endIndex && !stops.contains(raw[end]) { end = raw.index(after: end) }
        return String(raw[i..<end])
    }

    private static func finish(_ c: inout Car, _ fetchedAt: Int64) {
        c.armed = armedOfVst(c.vst)
        c.acc = bitOfVst(c.vst, 0x08)
        c.eng = bitOfVst(c.vst, 0x10)
        if let d = doorOfVst(c.vst) {
            c.doorValid = true
            c.doorOpen = d
        }
        c.speedKph = Int(parseLong(c.speed, 0))
        c.moving = c.speedKph > 0
        c.reportedAt = c.tdt > 0 ? c.tdt * 1000 : fetchedAt
        c.fetchedAt = fetchedAt
        // 1.70：gsmol 只认 0~2（1 在线 / 2 在线但到期 / 0 离线），其余当「没给」，不硬画
        if c.gsmol < 0 || c.gsmol > 2 { c.gsmol = -1 }
        if c.dir < 0 || c.dir >= 360 { c.dir = -1 }
    }

    /// 云端 vst 第 1 个字节（索引 0）的低 4 位 = 车门位，与蓝牙状态帧 `body[3]`
    /// 同源（原版 `parseVstStatus` 对两条路用同一套位表）。
    ///
    /// 0 = 四门全关，非 0 = 有车门开着；车机不区分哪一扇，开任意一门所有门一起置 1。
    /// 长度不足 3 字节时返回 nil —— 宁可显示「车门 —」，也不要把缺字段当成「全关」。
    static func doorOfVst(_ vst: String) -> Bool? {
        let b = Hex.to(vst)
        guard b.count >= 3 else { return nil }
        return (b[0] & 0x0F) != 0
    }

    /// vst 第 3 个字节的 0x20 位 = 已设防。
    ///
    /// 实测：停车未锁 `000001C0…`、停车已锁 `000021C0…`、行驶中 `000018A0…`。
    /// 行驶态该位为 0，所以"未设防"不代表"车一定停着"，调用方必须自己排除行驶。
    static func armedOfVst(_ vst: String) -> Bool {
        return bitOfVst(vst, 0x20)
    }

    /// vst 状态字节取某一位。第 3 个字节（索引 2）是状态字节：
    ///
    ///     0x08 ACC 通电   0x10 车辆启动（READY）   0x20 已设防（已锁）
    ///
    /// 三个实测样本互相印证：停车未锁 `000001C0`（b[2]=0x01，三位全 0）、
    /// 停车已锁 `000021C0`（b[2]=0x21，只有 0x20）、
    /// 行驶中 `000018A0`（b[2]=0x18，ACC 与启动同时置位）。
    ///
    /// 「ACC 通电但没启动」这一档目前没有实车样本，属按位定义推断 ——
    /// 界面上如实标「ACC 通电」，不硬报「已启动」。
    static func bitOfVst(_ vst: String, _ mask: UInt8) -> Bool {
        let b = Hex.to(vst)
        return b.count > 2 && (b[2] & mask) != 0
    }

    static func parseLong(_ s: String, _ def: Int64) -> Int64 {
        let t = s.trimmingCharacters(in: .whitespaces)
        return Int64(t) ?? def
    }

    /// 2.12：声明 Codable，车况快照可以序列化缓存到本地（冷启动直接显示上次状态）
    struct Car: Codable {
        var vst = ""
        var lat = ""
        var lng = ""
        var volt = ""
        var temp = ""
        var speed = ""
        var power = ""
        var mileage = ""
        var tdt: Int64 = 0
        /// 1.44：`sdt` = 服务端**最后一次收到车机数据**的时间（秒）。
        ///
        /// 和 `tdt`（定位时间）不是一回事：车停着不动时 tdt 几个小时都不变，
        /// 但车机每隔几分钟照常发一次心跳，sdt 会一直往前推。
        /// 判断「车机到底还在不在线」必须看 sdt，只看 tdt 会把在线的车判成失联。
        var sdt: Int64 = 0
        var speedKph = 0
        var reportedAt: Int64 = 0
        var moving = false
        var armed = false
        /// 1.30：vst 第 3 字节 0x08 位 = ACC 通电
        var acc = false
        /// 1.30：vst 第 3 字节 0x10 位 = 车辆已启动（READY）
        var eng = false
        /// 1.63：云端 vst 第 1 字节低 4 位 = 车门位（0 = 全关，非 0 = 有门开着）。
        /// 车机不区分单门 —— 开任意一门就是"全车车门打开"，客户端同样只做布尔。
        var doorValid = false
        var doorOpen = false
        /// 1.64：`lloc.dir` 行驶方向角（0~359°），-1 = 平台没给
        var dir = -1
        /// 1.70：`lloc.gsmol` 车机网络状态（不是信号格数）：1 = 在线，2 = 在线但到期，0 = 离线
        var gsmol = -1
        var fetchedAt: Int64 = 0
    }
}

struct IllegalState: Error, LocalizedError {
    let message: String
    init(_ m: String) { message = m }
    var errorDescription: String? { return message }
}


// ==========================================================================
//  SXKC/Net/NetClient.swift  ——  HTTP 客户端
// ==========================================================================

enum NetError: Error, LocalizedError {
    case dns(String)
    case connect(String)
    case io(String)
    case badHeader

    var errorDescription: String? {
        switch self {
        case .dns(let m): return "域名解析失败 \(m)"
        case .connect(let m): return "连接失败 \(m)"
        case .io(let m): return "读写失败 \(m)"
        case .badHeader: return "响应头异常"
        }
    }
}

/// 交易网关：TCP 3050，报文 = 8 位十进制长度 + (JSON + HMAC-SHA1 大写空密钥)。
///
/// 用 BSD socket 而不是 URLSession：服务端是裸 TCP 不是 HTTP，
/// 而且同步阻塞模型和 Android 版一一对应，排查时日志能直接对齐。
enum NetClient {

    static func call(_ json: String,
                     host: String,
                     port: UInt16,
                     connectTimeoutSec: Int32 = 12,
                     ioTimeoutSec: Int = 40) throws -> String {

        let sig = Crypto.hmacSha1Upper("", json)
        let payload = Array((json + sig).utf8)
        let header = Array(String(format: "%08ld", payload.count).utf8)

        let fd = try openSocket(host: host, port: port, timeoutMs: connectTimeoutSec * 1000)
        defer { closeSocket(fd) }

        setTimeouts(fd, seconds: ioTimeoutSec)
        try writeAll(fd, header + payload)

        let hb = try readExactly(fd, 8)
        let hStr = String(bytes: hb, encoding: .ascii)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard let len = Int(hStr), len > 0, len <= 4 * 1024 * 1024 else {
            throw NetError.badHeader
        }
        let body = try readExactly(fd, len)
        guard let text = String(bytes: body, encoding: .utf8) else {
            throw NetError.io("响应不是 UTF-8")
        }
        return text
    }

    // MARK: - socket

    fileprivate static func openSocket(host: String, port: UInt16, timeoutMs: Int32) throws -> Int32 {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP

        var res: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, String(port), &hints, &res)
        guard rc == 0, let head = res else {
            throw NetError.dns(String(cString: gai_strerror(rc)))
        }
        defer { freeaddrinfo(res) }

        var last = "没有可用地址"
        var cur: UnsafeMutablePointer<addrinfo>? = head

        while let ai = cur {
            let fd = socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
            if fd < 0 {
                last = "socket() 失败 errno \(errno)"
                cur = ai.pointee.ai_next
                continue
            }

            let oldFlags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, oldFlags | O_NONBLOCK)

            var r = connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen)
            if r < 0 && errno == EINPROGRESS {
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                r = poll(&pfd, 1, timeoutMs)
                if r == 0 {
                    last = "连接超时"
                    closeSocket(fd)
                    cur = ai.pointee.ai_next
                    continue
                }
                if r < 0 {
                    last = "poll 失败 errno \(errno)"
                    closeSocket(fd)
                    cur = ai.pointee.ai_next
                    continue
                }
                var soErr: Int32 = 0
                var slen = socklen_t(MemoryLayout<Int32>.size)
                if getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &slen) != 0 || soErr != 0 {
                    last = "被拒绝 errno \(soErr)"
                    closeSocket(fd)
                    cur = ai.pointee.ai_next
                    continue
                }
            } else if r < 0 {
                last = "connect 失败 errno \(errno)"
                closeSocket(fd)
                cur = ai.pointee.ai_next
                continue
            }

            _ = fcntl(fd, F_SETFL, oldFlags)
            return fd
        }

        throw NetError.connect(last)
    }

    fileprivate static func closeSocket(_ fd: Int32) {
        if fd >= 0 { _ = close(fd) }
    }

    fileprivate static func setTimeouts(_ fd: Int32, seconds: Int) {
        var tv = timeval(tv_sec: seconds, tv_usec: 0)
        let sz = socklen_t(MemoryLayout<timeval>.size)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sz)
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sz)
    }

    fileprivate static func writeAll(_ fd: Int32, _ bytes: [UInt8]) throws {
        var off = 0
        while off < bytes.count {
            let n: Int = bytes.withUnsafeBytes { p -> Int in
                let base = p.baseAddress!.advanced(by: off)
                return send(fd, base, bytes.count - off, 0)
            }
            if n <= 0 {
                if errno == EINTR { continue }
                throw NetError.io("发送失败 errno \(errno)")
            }
            off += n
        }
    }

    fileprivate static func readExactly(_ fd: Int32, _ count: Int) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: count)
        var off = 0
        while off < count {
            let n: Int = out.withUnsafeMutableBytes { p -> Int in
                let base = p.baseAddress!.advanced(by: off)
                return recv(fd, base, count - off, 0)
            }
            if n == 0 { throw NetError.io("连接被对端关闭") }
            if n < 0 {
                if errno == EINTR { continue }
                // 服务端把控制指令转给车机后要等车机回执，车机休眠时一直不回，
                // 这里就是读超时（EAGAIN）。给个能看懂的文案，别让界面出现 errno 35。
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    throw NetError.io("等车机回执超时")
                }
                throw NetError.io("接收失败 errno \(errno)")
            }
            off += n
        }
        return out
    }

    /// 在**已经连上**的 fd 上走一个来回（发一条、收一条）。
    /// 1.46 拆出来给 `NetConn` 复用：省掉每次新建连接的握手和登录。
    fileprivate static func roundTrip(_ fd: Int32, json: String, ioTimeoutSec: Int) throws -> String {
        let sig = Crypto.hmacSha1Upper("", json)
        let payload = Array((json + sig).utf8)
        let header = Array(String(format: "%08ld", payload.count).utf8)

        setTimeouts(fd, seconds: ioTimeoutSec)
        try writeAll(fd, header + payload)

        let hb = try readExactly(fd, 8)
        let hStr = String(bytes: hb, encoding: .ascii)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard let len = Int(hStr), len > 0, len <= 4 * 1024 * 1024 else {
            throw NetError.badHeader
        }
        let body = try readExactly(fd, len)
        guard let text = String(bytes: body, encoding: .utf8) else {
            throw NetError.io("响应不是 UTF-8")
        }
        return text
    }
}

// MARK: - 状态推送长连接（1.47）

/// 原版 `ConnTcpStatus` 的复刻 —— 这才是「车一动手机立刻知道」的真通道。
///
/// 1.46 的判断（"这套协议没有推送"）是错的，原因是我拿 3050 的报文格式去连 3011，
/// 服务端当然不理。原版 `SendTcpStatus.send()` 走的是 `getPortStatus2()` = **3011**，
/// 而且报文头完全不同：
///
///     发送：'$'(0x24) | hlen(1B = 2 或 3) | 长度(2*hlen 个 ASCII 十六进制) | uid(8B) | 0x02 | JSON+HMAC
///     接收：'$' | hlen | 2*hlen 个 ASCII 十六进制长度 | 正文
///           单字节 '^' 是心跳
///
/// 实测（2026-11-14 23:5x，账号 15980005334 / 车机 30071067124）：
/// 发一条 203100 订阅后，4.5 秒、6.4 秒各推一条完整状态，之后每 **8 秒** 一个 `^`，
/// 车机每次上报都会把新状态推过来。3010 端口反而直接断开（不是这个用途）。
final class PushLink {

    private let host: String
    private let port: UInt16

    private var fd: Int32 = -1
    private var stopFlag = false
    private let lock = NSLock()
    private var thread: Thread?
    private var frame: [UInt8] = []

    /// 回调都在后台线程触发，调用方自己切主线程
    var onText: ((String) -> Void)?
    var onBeat: (() -> Void)?
    var onState: ((Bool, String) -> Void)?

    private(set) var lastRecvAt = Date(timeIntervalSince1970: 0)
    private(set) var reconnects = 0

    init(host: String = CarAPI.HOST, port: UInt16 = CarAPI.PORT_PUSH) {
        self.host = host
        self.port = port
    }

    var alive: Bool {
        lock.lock(); defer { lock.unlock() }
        return fd >= 0
    }

    /// 组一帧订阅报文。uid 必须是登录拿到的数字 uid（原版 `UtilsField.uid()`）。
    static func makeFrame(json: String, uid: String) -> [UInt8] {
        let sig = Crypto.hmacSha1Upper("", json)
        let body = Array((json + sig).utf8)
        let u = UInt64(uid) ?? 0
        // %04X / %06X 配 UInt32，%016llX 配 UInt64 —— 直接传 Int 在 arm64 上
        // 会踩可变参数的槽位宽度，编码出来的帧头会错位。
        let head = body.count < 65535
            ? String(format: "2402%04X%016llX02", UInt32(body.count), u)
            : String(format: "2403%06X%016llX02", UInt32(body.count), u)
        var out = hexToBytes(head)
        out.append(contentsOf: body)
        return out
    }

    private static func hexToBytes(_ s: String) -> [UInt8] {
        var out = [UInt8]()
        var hi: UInt8?
        for ch in s.utf8 {
            let v: UInt8
            switch ch {
            case 48...57: v = ch - 48
            case 65...70: v = ch - 55
            case 97...102: v = ch - 87
            default: continue
            }
            if let h = hi { out.append((h << 4) | v); hi = nil } else { hi = v }
        }
        return out
    }

    func start(json: String, uid: String) {
        stop()
        lock.lock()
        stopFlag = false
        frame = PushLink.makeFrame(json: json, uid: uid)
        lock.unlock()

        let t = Thread { [weak self] in self?.loop() }
        t.name = "sxkc-push-link"
        t.stackSize = 512 * 1024
        lock.lock(); thread = t; lock.unlock()
        t.start()
    }

    /// 只打断、不关闭：`shutdown` 能让阻塞中的 `recv` 立刻返回，
    /// 而 fd 由 loop 线程自己收尾，避免两边同时 close 同一个 fd。
    func stop() {
        lock.lock()
        stopFlag = true
        let f = fd
        lock.unlock()
        if f >= 0 { shutdown(f, Int32(SHUT_RDWR)) }
    }

    private func stopped() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return stopFlag
    }

    private func loop() {
        var mode = 0            // 0 找包头 / 1 读 hlen / 2 读长度字段 / 3 读正文
        var headBuf: [UInt8] = []
        var needHead = 0
        var left = 0
        var body: [UInt8] = []

        while !stopped() {
            // 1) 没连接就先连 + 发订阅
            lock.lock()
            let needConnect = (fd < 0)
            let f0 = frame
            lock.unlock()

            if needConnect {
                var nfd: Int32 = -1
                do {
                    nfd = try NetClient.openSocket(host: host, port: port, timeoutMs: 10000)
                    NetClient.setTimeouts(nfd, seconds: 10)
                    try NetClient.writeAll(nfd, f0)
                    lock.lock()
                    if stopFlag {
                        lock.unlock()
                        _ = close(nfd)
                        return
                    }
                    fd = nfd
                    lock.unlock()
                    lastRecvAt = Date()
                    onState?(true, "已订阅")
                } catch {
                    if nfd >= 0 { _ = close(nfd) }
                    lock.lock(); reconnects += 1; lock.unlock()
                    onState?(false, error.localizedDescription)
                    Thread.sleep(forTimeInterval: 1.0)
                    continue
                }
            }

            // 2) 读一包（SO_RCVTIMEO 10 秒，超时只是空闲，不算断线）
            var buf = [UInt8](repeating: 0, count: 1024)
            let n = buf.withUnsafeMutableBytes { p -> Int in
                guard let base = p.baseAddress else { return -1 }
                return recv(fd, base, 1024, 0)
            }

            if n > 0 {
                lastRecvAt = Date()
                let chunk = Array(buf[0..<n])
                var i = 0
                while i < chunk.count {
                    let b = chunk[i]
                    switch mode {
                    case 0:
                        if b == 0x24 {                 // '$'
                            mode = 1
                        } else if b == 0x5E {           // '^' 心跳
                            onBeat?()
                        }
                        i += 1
                    case 1:
                        let hlen = Int(b)
                        if hlen > 0 && hlen < 3 {
                            needHead = hlen
                            headBuf = []
                            mode = 2
                        } else {
                            mode = 0
                        }
                        i += 1
                    case 2:
                        headBuf.append(b)
                        i += 1
                        if headBuf.count >= needHead {
                            let s = String(bytes: headBuf, encoding: .ascii) ?? ""
                            left = Int(s, radix: 16) ?? 0
                            body = []
                            mode = left > 0 ? 3 : 0
                        }
                    case 3:
                        body.append(b)
                        i += 1
                        if body.count >= left {
                            if let text = String(bytes: body, encoding: .utf8) {
                                onText?(text)
                            }
                            mode = 0
                            body = []
                        }
                    default:
                        mode = 0
                        i += 1
                    }
                }
                continue
            }

            // 3) 断线 / 半死连接
            var dead = false
            if n == 0 {
                dead = true
            } else {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    // 10 秒没数据是正常的（心跳 8 秒一个），但超过 40 秒一个字节
                    // 都没有就说明连接已经半死了，重连比干等强。
                    if Date().timeIntervalSince(lastRecvAt) > 40 { dead = true }
                    continue
                }
                dead = true
            }
            if dead {
                lock.lock()
                let f = fd
                fd = -1
                lock.unlock()
                if f >= 0 { _ = close(f) }
                mode = 0
                onState?(false, "连接断开")
                if stopped() { return }
                Thread.sleep(forTimeInterval: 1.0)
            }
        }

        lock.lock()
        let f = fd
        fd = -1
        lock.unlock()
        if f >= 0 { _ = close(f) }
    }
}

// MARK: - 常驻连接（1.46）

/// 一条不关的 TCP 连接，反复在它上面发查询。
///
/// 为什么值得单独写：以前每次查状态都是「新建 socket → 三次握手 → 发 → 收 → 关」，
/// 一次往返 200~400ms 且每次都要重新登录。实测（23:24，账号 15980005334）
/// 复用连接后单次查询 **0.03 秒**，一轮登录只做一次。
///
/// 它不是「服务端主动推送」—— 实测 3050 挂 165 秒、3010 挂 80 秒都收不到任何
/// 主动报文，这套协议根本没有推送（原版 202110 走的是第三方推送 SDK，
/// 登录报文里那两个 `pushid` / `pushchnl` 字段就是给它用的）。
/// 所以这里做的是「常驻连接 + 高频轮询」，把延迟压到 0.03 秒/次，
/// 剩下唯一的延迟就是车机自己的上报节奏（停车 183 秒、通电 46 秒）。
final class NetConn {

    private var fd: Int32 = -1
    private let mutex = NSLock()
    private let host: String
    private let port: UInt16

    /// 用来在界面上显示「常连接是否活着」
    private(set) var lastOK = Date(timeIntervalSince1970: 0)
    private(set) var lastError = ""

    init(host: String = CarAPI.HOST, port: UInt16 = CarAPI.PORT) {
        self.host = host
        self.port = port
    }

    var connected: Bool {
        mutex.lock(); defer { mutex.unlock() }
        return fd >= 0
    }

    func close() {
        mutex.lock(); defer { mutex.unlock() }
        closeLocked()
    }

    private func closeLocked() {
        if fd >= 0 {
            // 1.49：必须写全 `Darwin.close`。这个类自己有 `func close()`，
            // 直接写 `close(fd)` 会被解析成那个无参实例方法，编译报
            // “use of 'close' refers to instance method rather than global function”。
            // 1.48 就是这一行让整包编不过。
            _ = Darwin.close(fd)
            fd = -1
        }
    }

    private func ensureLocked() throws {
        if fd >= 0 { return }
        fd = try NetClient.openSocket(host: host, port: port, timeoutMs: 10000)
    }

    /// 发一条、收一条。断线会自动重连**并重试一次** —— 常驻连接最常见的失败
    /// 就是「空闲久了被 NAT 掐掉」，这时候重连重发几乎没有感知。
    func send(_ json: String, ioTimeoutSec: Int = 12) throws -> String {
        mutex.lock(); defer { mutex.unlock() }
        do {
            try ensureLocked()
            let text = try NetClient.roundTrip(fd, json: json, ioTimeoutSec: ioTimeoutSec)
            lastOK = Date()
            return text
        } catch {
            closeLocked()
            lastError = error.localizedDescription
            try ensureLocked()
            let text = try NetClient.roundTrip(fd, json: json, ioTimeoutSec: ioTimeoutSec)
            lastOK = Date()
            return text
        }
    }
}


// ==========================================================================
//  SXKC/Net/LLBAPI.swift  ——  菱菱邦（52Car 渠道）：车辆信息与预约充电
// ==========================================================================

/// 1.84：菱菱邦 / 52Car 渠道（B 账号）接口。
///
/// 只服务两件事：**车辆信息 9 项**（`queryDefaultCarStatus`）和**预约充电**
/// （`car/option/smart/charge/query` + `reserve`）。不碰 A 账号（顺心控车 TCP 协议）、
/// 蓝牙、自动开关锁。
///
/// ## 协议要点（对 52Car 1.1.3 实测 + 反汇编核对）
/// - 域名 `https://carc.baojun.net`，路径 **带 `/sgmw` 前缀**，POST JSON 明文即可；
/// - 签名：`sha256( path + accessToken + nonce + 毫秒时间戳 + "1920" )` 小写 hex，
///   其中 `path` 就是 `/sgmw/...` 的完整路径（**必须带 `/sgmw`**），`nonce` 是 32 位
///   无横线 hex，末尾 `"1920"` 是 appVersion/appVersionCode；
/// - 请求头固定带 `sgmwaccesstoken / sgmwtimestamp / sgmwnonce / sgmwsignature` 等 24 项；
/// - 响应正常是明文 JSON（`result:true/false`、`data`、`errorCode`、`errorMessage`）；
///   个别情况下服务端会用 `{"sd":"M<base64>"}` 包裹：去首字符 M → Base64 → AES-128-CBC
///   （key `F6F472F595B511EA9237685B35A8F866`，IV 全 0）→ 再 Base64 → JSON，
///   这里留了 `decodeSD` 兜底。

enum LLBError: LocalizedError {
    case noToken
    case network(String)
    case api(String)
    case badResponse

    var errorDescription: String? {
        switch self {
        case .noToken: return "还没填菱菱邦 Token"
        case .network(let s): return s
        case .api(let s): return s
        case .badResponse: return "返回格式不对"
        }
    }
}

/// 车辆信息 9 项 + 顺手带上的读数（来自 `data.carStatus` / `data.carInfo`）。
///
/// 字段名来自实测响应（2026-12-27，五菱之光 EV / 五菱 k-car，采集时间 10:54:48）：
/// - 电池健康度 93% → `batSOH`（`batHealth` 同值）
/// - 电池剩余度数 6.8 度 → `leftBatteryPower`
/// - 电池温度 8℃ → `batAvgTemp`（另有 `batMinTemp` / `batMaxTemp`）
/// - 电机温度 9℃ → `tmActTemp`
/// - 控制器温度 8℃ → `invActTemp`
/// - 小电瓶电压 12.38V → `lowBatVol`（直接是伏，不是十倍）
/// - 当前电压 10.9V → `voltage`
/// - 当前电流 0A → `current`
/// - 插枪 / 充电：`charging`（0/1）、`vecChrgingSts`、`wireConnect`（这台车恒为空串）；
///   `statusName` 这台车熄火 / 上电 / 行驶中都返回「补电中」，实测不可信 ——
///   1.93 起不解析不显示；`yesterMileage` 恒为 '0'，昨日里程走 `/car/yesterday/mileage`。
struct LLBStatus: Codable {
    var batteryHealth = ""
    var remainingEnergy = ""
    var batteryTemp = ""
    var motorTemp = ""
    var invTemp = ""
    var lowBatVol = ""
    var voltage = ""
    var current = ""
    var soc = ""
    var range = ""
    var charging = ""
    var vecSts = ""
    var wireConnect = ""
    var rechargeStatus = ""
    var collectTime = ""
    var vin = ""
    var carName = ""
    var carType = ""
    var carModel = ""       // 1.93 车辆档案：车型配置（carInfo.model，如「进取型」）
    var carYear = ""        // 1.93 车辆档案：年款（carInfo.carYear）
    var colorName = ""      // 1.93 车辆档案：颜色（carInfo.colorName）
    var vsn = ""            // 1.93 车辆档案：车机版本（carInfo.vsn）
    // 1.85：车辆概况（52Car 车辆卡同款数据）
    var mileage = ""      // 总里程（mileage，整数公里）
    var doorOpen = ""     // doorOpenStatus：0 全关 / 非 0 有门开着（1.97 起保留显示；实测开门为 1）
    // 1.97：车窗（windowStatus / window1..4Status / OpenDegree）在这台车上 16 个字段恒为 0，
    // 主驾窗开着也报 0（2026-12-27 实测）→ 不可用，字段与解析已整块删除。
    /// 1.94：充电剩余时间（**分钟**，车机推算）。实测 2026-12-27 充电中 61→60 每分钟 -1；
    /// `carInfo.supportChargeRemain=1` 表示这台车支持上报。未充电/满电时可能为 0 或空。
    var leftChargeTime = ""
    /// 1.93：`accActPos` 实测是**油门踏板开度**（0~76.86%），不是上电档位 —— 只做参考，不参与判定
    var accelPos = ""
    /// 1.93：`doorLockStatus` 实测随落锁/解锁实时变化（0 未锁 / 1 已锁），可用作云端锁态兜底
    var doorLock = ""
    /// 1.93：车辆实时坐标（GPS，WGS-84 原始值），用来估算车速
    var lat = ""
    var lng = ""

    /// 充电中：`charging == "1"` 或 `vecChrgingSts == "1"`
    var isCharging: Bool {
        return charging == "1" || vecSts == "1"
    }

    /// 1.93：云端锁态（true 已锁 / false 未锁 / nil 读不到）
    var lockedState: Bool? {
        let s = doorLock.trimmingCharacters(in: .whitespacesAndNewlines)
        if s == "1" { return true }
        if s == "0" { return false }
        return nil
    }

    /// 1.89：是否已上电（高压接触器吸合 / 车辆已启动 READY，可行驶）。
    ///
    /// 1.93 修正：原先把 `accActPos`（实测是油门踏板开度）当「上电档位」，语义错了；
    /// 行驶中停车等红灯 acc=0 时它还会误判，好在后面电压/电流兜住了。现在只保留硬判据：
    /// 动力电池电压 ≥ 100V（五菱之光 EV 正常约 300V）或电流 ≥ 1A（DC-DC 工作）。
    ///
    /// 2.48 修正：充电时车是熄火锁着的，**不能算「已上电」**。原来 `isCharging → true`
    /// 和「电压≥100V / 电流≥1A」两条判据在充电时都会误触发（充电时动力电池 300V、
    /// 电流 9.7A 天然满足），把「熄火锁车充电」误判成「已上电/Ready」。
    /// 充电状态由 `powerText` 单独表达成「充电中」，不混进「已上电」。
    ///
    /// 注：`statusName`（接口原样返回「补电中」）熄火/行驶中都是「补电中」，实测不可信，已不解析不显示。
    var isPowered: Bool {
        if isCharging || rechargeStatus == "1" { return false }
        let v = Double(voltage.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let i = Double(current.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        return v >= 100 || i >= 1
    }

    /// 上电状态文案。2.48：充电中优先显示「充电中」（车熄火锁着在补电），
    /// 不再是「已上电」。
    var powerText: String {
        if isCharging || rechargeStatus == "1" { return "充电中" }
        return isPowered ? "已上电" : "未上电"
    }

    /// 1.93：A（蓝牙/远程）+ B（云端电压电流）双源统一判定：
    /// 充电中优先，其次任一源判上电都算已上电。
    func unifiedPowerText(blePowered: Bool) -> String {
        if isCharging { return "充电中" }
        if isPowered || blePowered { return "已上电" }
        return "未上电"
    }

    /// 插枪状态：1 已插枪 / 0 未插枪 / nil 无法判断。
    ///
    /// `wireConnect` 是充电线连接字段，但这台车恒为空串；为空时退回充电状态字段近似：
    /// 正在充电必然插着枪，没在充电按未插枪算。以后车机给了 `wireConnect` 就以它为准。
    var plugState: Int? {
        let w = wireConnect.trimmingCharacters(in: .whitespacesAndNewlines)
        if !w.isEmpty {
            return (w == "1" || w.lowercased() == "true") ? 1 : 0
        }
        return isCharging ? 1 : 0
    }

    var plugText: String {
        if isCharging { return "充电中" }
        switch plugState {
        case .some(1): return "已插枪"
        case .some(0): return "未插枪"
        default: return "—"
        }
    }
}

/// 预约充电（每日循环时段）。`charge/query` 的 `data` 字段：
/// `startHour / startMinute / endHour / endMinute / chargeLimit / chargeModel /
/// chargeRequest / collectTime`（未预约时服务端**不返回 data**）。
struct LLBReserve: Codable {
    var startHour = ""
    var startMinute = ""
    var endHour = ""
    var endMinute = ""
    var chargeLimit = ""
    var chargeModel = ""
    var chargeRequest = ""
    var collectTime = ""

    var hasReservation: Bool {
        return !startHour.isEmpty && !startMinute.isEmpty
            && !endHour.isEmpty && !endMinute.isEmpty
    }

    private static func hh(_ h: String, _ m: String) -> String {
        guard let hi = Int(h), let mi = Int(m) else { return "--:--" }
        return String(format: "%02d:%02d", hi, mi)
    }

    var startText: String { return LLBReserve.hh(startHour, startMinute) }
    var endText: String { return LLBReserve.hh(endHour, endMinute) }

    var text: String {
        return hasReservation ? "每天 \(startText)–\(endText)" : "未设置"
    }
}

enum LLBAPI {

    static let base = "https://carc.baojun.net"
    static let appVersion = "1920"
    static let appCode = "sgmw_llb"
    static let clientID = "2019041810222516127"
    static let clientSecret = "8c5a7a7d7d6f4a5e8c6b8d9e0f1a2b3c"
    static let aesKeyHex = "F6F472F595B511EA9237685B35A8F866"

    // MARK: 签名与请求

    private static func nowMillis() -> String {
        let t = Date().timeIntervalSince1970 * 1000.0
        return String(Int64(t))
    }

    private static func makeNonce() -> String {
        return UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    }

    /// 车控签名：`sha256(path + token + nonce + ts + "1920")`，小写 hex。
    /// `path` 必须带 `/sgmw` 前缀（实测少了或去掉了会报 `500011 车控签名不合规`）。
    static func signature(path: String, token: String, nonce: String, ts: String) -> String {
        return Crypto.sha256Hex(path + token + nonce + ts + appVersion)
    }

    private static func headers(path: String, token: String, ts: String, nonce: String) -> [String: String] {
        return [
            "Content-Type": "application/json; charset=UTF-8",
            "Accept": "application/json",
            "User-Agent": "okhttp/4.9.0",
            "channel": "lingbang",
            "platform": "Android",
            "appVersionCode": appVersion,
            "version": appVersion,
            "imei": "unknown",
            "deviceModel": "V1938CT",
            "deviceBrand": "vivo",
            "deviceType": "Android",
            "accessChannel": "1",
            "sgmwaccesstoken": token,
            "sgmwtimestamp": ts,
            "sgmwnonce": nonce,
            "safe-level": "0",
            "sgmwclientid": clientID,
            "sgmwclientsecret": clientSecret,
            "sgmwappcode": appCode,
            "sgmwappversion": appVersion,
            "sgmwsystemversion": "10",
            "sgmwplatformno": "android",
            "sgmwsignature": signature(path: path, token: token, nonce: nonce, ts: ts)
        ]
    }

    private static func isOK(_ j: [String: Any]) -> Bool {
        if let b = j["result"] as? Bool { return b }
        if let n = j["result"] as? NSNumber { return n.boolValue }
        if let s = j["result"] as? String { return s == "true" || s == "1" }
        return false
    }

    private static func errorText(_ j: [String: Any]) -> String {
        let msg = (j["errorMessage"] as? String) ?? (j["message"] as? String) ?? ""
        var code = ""
        if let c = j["errorCode"] as? String { code = c }
        else if let c = j["errorCode"] as? NSNumber { code = c.stringValue }
        if msg.isEmpty && code.isEmpty { return "接口返回失败" }
        if code.isEmpty { return msg }
        if msg.isEmpty { return "错误码 \(code)" }
        return "\(msg)（\(code)）"
    }

    /// POST 一个接口，返回解析后的整包字典（`result:true` 才算成功）。
    /// 回调已在主线程。
    static func call(_ path: String, body: [String: Any], token: String,
                     completion: @escaping (Result<[String: Any], Error>) -> Void) {
        let tk = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !tk.isEmpty else {
            DispatchQueue.main.async { completion(.failure(LLBError.noToken)) }
            return
        }
        guard let url = URL(string: base + path) else {
            DispatchQueue.main.async { completion(.failure(LLBError.badResponse)) }
            return
        }
        let ts = nowMillis()
        let nonce = makeNonce()
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 20
        let h = headers(path: path, token: tk, ts: ts, nonce: nonce)
        for (k, v) in h {
            req.setValue(v, forHTTPHeaderField: k)
        }
        req.httpBody = (try? JSONSerialization.data(withJSONObject: body, options: [])) ?? Data("{}".utf8)

        URLSession.shared.dataTask(with: req) { data, _, err in
            if let err = err {
                let msg = "网络错误：\(err.localizedDescription)"
                DispatchQueue.main.async { completion(.failure(LLBError.network(msg))) }
                return
            }
            let raw = data ?? Data()
            var json = LLBAPI.parseJSON(raw)
            if let j = json, let sd = j["sd"] as? String {
                json = LLBAPI.decodeSD(sd)
            }
            guard let j = json else {
                DispatchQueue.main.async { completion(.failure(LLBError.badResponse)) }
                return
            }
            if LLBAPI.isOK(j) {
                DispatchQueue.main.async { completion(.success(j)) }
            } else {
                let msg = LLBAPI.errorText(j)
                DispatchQueue.main.async { completion(.failure(LLBError.api(msg))) }
            }
        }.resume()
    }

    private static func parseJSON(_ data: Data) -> [String: Any]? {
        guard !data.isEmpty else { return nil }
        guard let obj = try? JSONSerialization.jsonObject(with: data, options: []) else { return nil }
        return obj as? [String: Any]
    }

    /// 解 `{"sd":"M<base64>"}` 包裹：去首字符 M → Base64 → AES-128-CBC(零 IV) → 再 Base64 → JSON。
    /// 实测这组请求头下服务端直接给明文，走不到这里；留着兜底。
    private static func decodeSD(_ s: String) -> [String: Any]? {
        guard s.count > 1 else { return nil }
        let b64 = String(s.dropFirst())
        guard let outer = Data(base64Encoded: b64, options: []) else { return nil }
        let key = Hex.to(aesKeyHex)
        let iv = [UInt8](repeating: 0, count: 16)
        guard let plain = try? Crypto.aesCbcDecrypt(key: key, iv: iv, data: [UInt8](outer)) else { return nil }
        guard let text = String(bytes: plain, encoding: .utf8) else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let inner = Data(base64Encoded: trimmed, options: []) else { return nil }
        // 少数响应会在外层再套 gzip（1f 8b）；当前请求头下没有遇到过，遇到就按解析失败处理
        if inner.count > 2 && inner[0] == 0x1f && inner[1] == 0x8b { return nil }
        return parseJSON(inner)
    }

    // MARK: 取值工具

    private static func val(_ d: [String: Any], _ k: String) -> String {
        guard let v = d[k] else { return "" }
        if let s = v as? String { return s.trimmingCharacters(in: .whitespacesAndNewlines) }
        if let n = v as? NSNumber { return n.stringValue }
        return "\(v)"
    }

    // MARK: 1.87 账号密码登录（自动拿 Access Token）

    /// 登录接口（52Car 1.1.3 反汇编核对 + 实测）：
    /// `POST https://hapi.00bang.cn/llb/oauth/llb/ucenter/login`，
    /// 表单 `mobile / password / client_id / client_secret / response_type=token / state`。
    ///
    /// - `client_id` = `2019041810222516127`，`client_secret` = `c5ad2a…0310`
    ///   （和车控接口那套 `sgmw_llb` 的不是同一个，实测只带这些参数才过 `160002` 校验）；
    /// - `state` 是去横线的 UUID hex；
    /// - 密码**原样明文**提交（反汇编里没看到哈希/加密），这里也不做本地哈希；
    /// - 成功时从 `data.access_token` 取 Token（兜底再找 `accessToken` / `token`）；
    /// - 失败把服务端的 `errorMessage` 原样带回（实测假账号会返回 `40051 密码错误…`）。
    static let loginURL = "https://hapi.00bang.cn/llb/oauth/llb/ucenter/login"
    static let loginClientID = "2019041810222516127"
    static let loginClientSecret = "c5ad2a4290faa3df39683865c2e10310"

    /// 表单值编码：只保留字母数字和 `-._~`，其余全部百分号转义
    /// （`urlQueryAllowed` 会漏掉 `&` `+` `=`，密码里带这些符号会把表单切坏）。
    private static func formEncode(_ s: String) -> String {
        var cs = CharacterSet.alphanumerics
        cs.insert(charactersIn: "-._~")
        return s.addingPercentEncoding(withAllowedCharacters: cs) ?? s
    }

    private static func findToken(_ j: [String: Any]) -> String {
        if let d = j["data"] as? [String: Any] {
            for k in ["access_token", "accessToken", "token"] {
                let v = val(d, k)
                if !v.isEmpty { return v }
            }
        }
        for k in ["access_token", "accessToken", "token"] {
            let v = val(j, k)
            if !v.isEmpty { return v }
        }
        return ""
    }

    /// 1.93：登录接口返回的凭证（实测 2026-12-27：`access_token` + `refresh_token` + `expires_in` 90 天）
    struct LLBLogin {
        var token = ""
        var refreshToken = ""
        var expiresIn = ""
    }

    private static func findRefresh(_ j: [String: Any]) -> String {
        if let d = j["data"] as? [String: Any] {
            for k in ["refresh_token", "refreshToken"] {
                let v = val(d, k)
                if !v.isEmpty { return v }
            }
        }
        return ""
    }

    private static func findExpiresIn(_ j: [String: Any]) -> String {
        if let d = j["data"] as? [String: Any] {
            for k in ["expires_in", "expiresIn"] {
                let v = val(d, k)
                if !v.isEmpty { return v }
            }
        }
        return ""
    }

    /// 1.93：会话失效判定（实测被别处登录顶掉后返回 errorCode 500009
    /// 「SgmwAccessToken参数不合法，请检查参数」；errorText 会把错误码拼在末尾）。
    static func isSessionExpired(_ error: Error) -> Bool {
        let m = error.localizedDescription
        if m.contains("500009") || m.contains("500008") { return true }
        if m.contains("Token") && m.contains("不合法") { return true }
        return false
    }

    static func login(mobile: String, password: String,
                      completion: @escaping (Result<LLBLogin, Error>) -> Void) {
        let m = mobile.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !m.isEmpty, !password.isEmpty else {
            DispatchQueue.main.async { completion(.failure(LLBError.api("手机号和密码都要填"))) }
            return
        }
        guard let url = URL(string: loginURL) else {
            DispatchQueue.main.async { completion(.failure(LLBError.badResponse)) }
            return
        }
        let state = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let form: [(String, String)] = [
            ("mobile", m),
            ("password", password),
            ("client_id", loginClientID),
            ("client_secret", loginClientSecret),
            ("response_type", "token"),
            ("state", state)
        ]
        let body = form.map { formEncode($0.0) + "=" + formEncode($0.1) }.joined(separator: "&")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 20
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("okhttp/4.9.0", forHTTPHeaderField: "User-Agent")
        req.httpBody = Data(body.utf8)

        URLSession.shared.dataTask(with: req) { data, _, err in
            if let err = err {
                let msg = "网络错误：\(err.localizedDescription)"
                DispatchQueue.main.async { completion(.failure(LLBError.network(msg))) }
                return
            }
            let raw = data ?? Data()
            var json = LLBAPI.parseJSON(raw)
            if let j = json, let sd = j["sd"] as? String {
                json = LLBAPI.decodeSD(sd)
            }
            guard let j = json else {
                DispatchQueue.main.async { completion(.failure(LLBError.badResponse)) }
                return
            }
            let tk = LLBAPI.findToken(j)
            if !tk.isEmpty {
                var lg = LLBLogin()
                lg.token = tk
                lg.refreshToken = LLBAPI.findRefresh(j)
                lg.expiresIn = LLBAPI.findExpiresIn(j)
                DispatchQueue.main.async { completion(.success(lg)) }
            } else {
                let msg = LLBAPI.errorText(j)
                DispatchQueue.main.async { completion(.failure(LLBError.api(msg))) }
            }
        }.resume()
    }

    // MARK: 车辆信息

    /// 车辆信息：`/sgmw/userCarRelation/queryDefaultCarStatus`（body `{}`，取默认车辆）。
    static func fetchStatus(token: String, completion: @escaping (Result<LLBStatus, Error>) -> Void) {
        call("/sgmw/userCarRelation/queryDefaultCarStatus", body: [:], token: token) { res in
            switch res {
            case .failure(let e):
                completion(.failure(e))
            case .success(let j):
                guard let data = j["data"] as? [String: Any] else {
                    completion(.failure(LLBError.badResponse))
                    return
                }
                let cs = data["carStatus"] as? [String: Any] ?? [:]
                let ci = data["carInfo"] as? [String: Any] ?? [:]
                var st = LLBStatus()
                st.batteryHealth = val(cs, "batSOH")
                if st.batteryHealth.isEmpty { st.batteryHealth = val(cs, "batHealth") }
                st.remainingEnergy = val(cs, "leftBatteryPower")
                st.batteryTemp = val(cs, "batAvgTemp")
                st.motorTemp = val(cs, "tmActTemp")
                st.invTemp = val(cs, "invActTemp")
                st.lowBatVol = val(cs, "lowBatVol")
                st.voltage = val(cs, "voltage")
                st.current = val(cs, "current")
                st.soc = val(cs, "batterySoc")
                st.range = val(cs, "leftMileage")
                st.mileage = val(cs, "mileage")
                // 门总状态；分门兜底（door1..4、尾门）。
                // 1.97：车门实测可用（2026-12-27 开门时 doorOpenStatus=1、door1OpenStatus=1，其余 0），保留。
                // 车窗 16 个字段恒为 0（主驾窗开着也报 0）→ 1.97 已删除车窗字段与解析，界面不显示。
                st.doorOpen = val(cs, "doorOpenStatus")
                if st.doorOpen.isEmpty {
                    let parts = ["door1OpenStatus", "door2OpenStatus", "door3OpenStatus",
                                 "door4OpenStatus", "tailDoorOpenStatus"]
                        .map { val(cs, $0) }
                        .filter { !$0.isEmpty }
                    if !parts.isEmpty { st.doorOpen = parts.contains("1") ? "1" : "0" }
                }
                st.doorLock = val(cs, "doorLockStatus")
                st.accelPos = val(cs, "accActPos")
                st.lat = val(cs, "latitude")
                st.lng = val(cs, "longitude")
                st.charging = val(cs, "charging")
                st.vecSts = val(cs, "vecChrgingSts")
                // 1.94：充电剩余分钟数（carInfo.supportChargeRemain=1 时车机上报）
                st.leftChargeTime = val(cs, "leftChargeTime")
                // wireConnect 这台车恒为空串；保留字段但不作为判断依据
                st.wireConnect = val(cs, "wireConnect")
                st.rechargeStatus = val(cs, "rechargeStatus")
                // statusName 实测熄火/上电/行驶都返回「补电中」，不可信 → 不解析不显示
                st.collectTime = val(cs, "collectTime")
                st.vin = val(ci, "vin")
                st.carName = val(ci, "carName")
                st.carType = val(ci, "carTypeName")
                st.carModel = val(ci, "model")
                st.carYear = val(ci, "carYear")
                st.colorName = val(ci, "colorName")
                st.vsn = val(ci, "vsn")
                completion(.success(st))
            }
        }
    }

    // MARK: 昨日行驶里程（1.85）

    /// `/sgmw/car/yesterday/mileage`，body `{"vin": VIN}`。
    /// 实测返回：`{"result":true,"data":{"trip":80,"showSmartParking":false}}`，
    /// `trip` 是数字（公里）。失败 / 无数据返回空串，界面显示「—」。
    static func fetchYesterday(token: String, vin: String,
                               completion: @escaping (Result<String, Error>) -> Void) {
        call("/sgmw/car/yesterday/mileage", body: ["vin": vin], token: token) { res in
            switch res {
            case .failure(let e):
                completion(.failure(e))
            case .success(let j):
                let d = j["data"] as? [String: Any] ?? [:]
                completion(.success(val(d, "trip")))
            }
        }
    }

    // MARK: 预约充电

    /// 当前预约：`/sgmw/car/option/smart/charge/query`，body `{"vin": VIN}`。
    /// 没预约时服务端返回 `result:true` 但没有 `data` 字段 → 解析成空 `LLBReserve`。
    static func fetchReserve(token: String, vin: String, completion: @escaping (Result<LLBReserve, Error>) -> Void) {
        call("/sgmw/car/option/smart/charge/query", body: ["vin": vin], token: token) { res in
            switch res {
            case .failure(let e):
                completion(.failure(e))
            case .success(let j):
                let d = j["data"] as? [String: Any] ?? [:]
                var rv = LLBReserve()
                rv.startHour = val(d, "startHour")
                rv.startMinute = val(d, "startMinute")
                rv.endHour = val(d, "endHour")
                rv.endMinute = val(d, "endMinute")
                rv.chargeLimit = val(d, "chargeLimit")
                rv.chargeModel = val(d, "chargeModel")
                rv.chargeRequest = val(d, "chargeRequest")
                rv.collectTime = val(d, "collectTime")
                completion(.success(rv))
            }
        }
    }

    private static func isoSec(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f.string(from: d)
    }

    /// 保存预约：`/sgmw/car/option/smart/charge/reserve`。
    ///
    /// 52Car 的请求体（反汇编核对）：`vin`、`startTime`、`endTime`、`status = 1`；
    /// 时间是本地时间字符串 `yyyy-MM-dd HH:mm:ss`（日期取今天，只用到时、分）。
    static func saveReserve(token: String, vin: String,
                            startHour: Int, startMinute: Int,
                            endHour: Int, endMinute: Int,
                            completion: @escaping (Result<Bool, Error>) -> Void) {
        let cal = Calendar.current
        let now = Date()
        let start = cal.date(bySettingHour: startHour, minute: startMinute, second: 0, of: now) ?? now
        var end = cal.date(bySettingHour: endHour, minute: endMinute, second: 0, of: now) ?? now
        // 结束必须晚于开始（52Car 界面同样拦这一条）
        if end <= start { end = cal.date(byAdding: .day, value: 1, to: end) ?? end }
        let body: [String: Any] = [
            "vin": vin,
            "startTime": isoSec(start),
            "endTime": isoSec(end),
            "status": 1
        ]
        call("/sgmw/car/option/smart/charge/reserve", body: body, token: token) { res in
            switch res {
            case .failure(let e):
                completion(.failure(e))
            case .success:
                completion(.success(true))
            }
        }
    }

    /// 取消预约：同一个 `reserve` 接口，`status = 0`；
    /// 52Car 的做法是 `startTime = 现在`、`endTime = 现在 + 120 秒`（反汇编核对）。
    static func cancelReserve(token: String, vin: String,
                              completion: @escaping (Result<Bool, Error>) -> Void) {
        let now = Date()
        let end = now.addingTimeInterval(120)
        let body: [String: Any] = [
            "vin": vin,
            "startTime": isoSec(now),
            "endTime": isoSec(end),
            "status": 0
        ]
        call("/sgmw/car/option/smart/charge/reserve", body: body, token: token) { res in
            switch res {
            case .failure(let e):
                completion(.failure(e))
            case .success:
                completion(.success(true))
            }
        }
    }
}

/// 1.84：B 账号（菱菱邦 / 52Car 渠道）的前台状态。
///
/// 和 `AutoEngine` 完全独立：这里只读车辆信息与预约充电，不发任何控车指令，
/// 也不参与蓝牙 / 自动开关锁 / 小组件。
final class LLBStore: ObservableObject {

    static let shared = LLBStore()

    @Published var token: String
    @Published var status: LLBStatus?
    @Published var reserve: LLBReserve?
    @Published var loading = false
    @Published var reserveBusy = false
    /// 最近一次结论：`✓ 已更新` / `✗ 网络错误：…` 等，直接显示在卡片下方
    @Published var note = ""
    /// 1.85：昨日行驶里程（公里，`/car/yesterday/mileage` 的 `data.trip`；读不到为空）
    @Published var yesterdayTrip = ""
    /// 1.87：账号密码登录中 / 登录错误（直接显示在登录框下方）
    @Published var loggingIn = false
    @Published var loginError = ""
    /// 1.87：充电详情弹层请求。`refresh()` 发现「没充 → 充电中」时置 true，
    /// 主页（或正在看车辆信息页时由该页）弹一次后清掉；手动点「充电详情」也可置 true。
    @Published var showChargeSheet = false
    /// 1.93：用两次车机 GPS 位移 / 采集时间估算的车速（km/h，0 = 停车或算不出）
    @Published var estSpeedKph = 0
    /// 1.93：今日能耗摘要（「今日 2 km · 0.5 度 · 百公里 25.0 度」），没数据为空
    @Published var ecoText = ""
    /// 2.33：每日能耗历史（含今日），供能耗统计页展示；升序（最早在前）
    @Published var energyHistory: [EnergyDay] = []
    /// 2.35：充电记录（每次充电一条，含时间/度数/费用/位置）；升序（最早在前）
    @Published var chargeRecords: [ChargeRecord] = []
    /// 1.93：最近一次自动重新登录的状态提示（空 = 没发生）
    @Published var reloginNote = ""

    private var lastFetch: Date?
    /// 上一次读到的充电状态：只在 false/nil → true 时自动弹，已在充电不重复弹
    private var lastCharging: Bool?
    /// 1.93：正在自动重新登录（防止失败后连环重试）
    private var relogging = false
    /// 1.93：后台轮询定时器（仅前台跑；2.03 起节拍跟页面走：车辆信息页 10 秒，其它页面 60 秒）
    private var pollTimer: Timer?
    /// 2.03：车辆信息页当前是否可见。控制轮询档位：
    /// - 在车辆信息页：10 秒（与车机约 10 秒一帧的采集对齐，实测每次都能拿到新帧）；
    /// - 其它页面：60 秒（主页卡片看一眼总览够用，也够触发充电提醒 / 日记 / 估算车速）。
    /// 与蓝牙、通道模式完全无关 —— 菱菱邦 B 账号是纯网络接口，不看蓝牙连没连、也不管「仅蓝牙」。
    private var detailVisible = false
    /// 2.03：当前档位的刷新间隔（秒）
    private var pollInterval: TimeInterval { detailVisible ? 10 : 60 }
    /// 1.93：上一次 GPS 锚点（算车速用）
    private var lastLat: Double?
    private var lastLng: Double?
    private var lastLocT: Date?

    /// 2.35：进行中充电的锚点（开始时刻 / 开始剩余度数 / 车机坐标），结束充电时用。
    /// App 单实例，冷启动时若已在充电（prev == nil）不会记锚点 —— 与充电度数同样的已知限制。
    private var chargeStartAt: Int64 = 0
    private var chargeStartKwh: Double = 0
    private var chargeStartLat: Double = 0
    private var chargeStartLng: Double = 0

    init() {
        token = Store.shared.llbToken
        // 2.11：冷启动先读上次缓存，立即显示旧数据，避免「正在读取车辆信息…」闪烁。
        // 之后由 onAppear / 前台轮询静默刷新，数据到位后覆盖缓存。
        if !token.isEmpty {
            if let c = Store.shared.loadLLBStatus() {
                status = c
                lastFetch = Date(timeIntervalSince1970: TimeInterval(Store.shared.llbCacheAt))
                // 让用户知道当前是缓存：底部提示「上次数据 · 已缓存」，静默刷新成功后会被「✓ 已更新」覆盖
                let t = LLBStore.shortClock(c.collectTime)
                note = "上次数据 · 已缓存（更新 " + t + "）"
            }
            reserve = Store.shared.loadLLBReserve()
        }
    }

    var configured: Bool {
        return !token.isEmpty
    }

    /// 预约充电要用的 VIN：优先本次车况里的，其次存下来的
    var vin: String {
        if let v = status?.vin, !v.isEmpty { return v }
        return Store.shared.llbVin
    }

    func setToken(_ t: String) {
        let v = t.trimmingCharacters(in: .whitespacesAndNewlines)
        Store.shared.llbToken = v
        token = v
        lastFetch = nil
        note = ""
        loginError = ""
        if v.isEmpty {
            status = nil
            reserve = nil
            yesterdayTrip = ""
            lastCharging = nil
            showChargeSheet = false
            estSpeedKph = 0
            ecoText = ""
            lastLat = nil; lastLng = nil; lastLocT = nil
            Store.shared.llbVin = ""
            // 1.93：Token 清空时连同续期凭证一起清
            Store.shared.llbRefreshToken = ""
            Store.shared.llbTokenExpiresAt = 0
            // 2.11：清空车辆信息缓存，换账号不留旧数据
            Store.shared.clearLLBCache()
        }
    }

    // MARK: 1.87 账号密码登录 / 退出

    /// 用菱菱邦（五菱）账号手机号 + 密码登录，成功后自动拿 Access Token：
    /// Token 存 `Store.llbToken`（与手动粘贴一样），手机号存 `Store.llbMobile` 回填，
    /// 密码只进系统 Keychain（`Keychain.set`，ThisDeviceOnly，不随备份走）。
    /// 1.93：同时保存 refresh_token 与过期时间；遇到 500009 会自动用这组密码重登一次。
    func login(mobile: String, password: String, done: @escaping (Bool) -> Void) {
        guard !loggingIn else { done(false); return }
        let m = mobile.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !m.isEmpty, !password.isEmpty else {
            loginError = "请填写手机号和密码"
            done(false)
            return
        }
        loggingIn = true
        loginError = ""
        LLBAPI.login(mobile: m, password: password) { [weak self] res in
            guard let self = self else { return }
            self.loggingIn = false
            switch res {
            case .success(let lg):
                let prev = Store.shared.llbMobile
                self.applyLogin(lg)
                Store.shared.llbMobile = m
                Keychain.set(m, for: Keychain.mobileKey)
                Keychain.set(password, for: Keychain.passwordKey)
                // 1.96：手机号正好是某个已存账号槽 → 记为当前槽并回填密码；否则是手动账号
                if let slot = Store.shared.llbSlots.first(where: {
                    $0.mobile.trimmingCharacters(in: .whitespacesAndNewlines) == m
                }) {
                    Store.shared.llbActiveSlot = slot.id
                    Keychain.set(password, for: Keychain.slotPasswordKey(slot.id))
                } else {
                    Store.shared.llbActiveSlot = 0
                }
                if prev != m { self.resetForNewAccount() }
                self.loginError = ""
                self.reloginNote = ""
                self.refresh()
                done(true)
            case .failure(let err):
                self.loginError = err.localizedDescription
                done(false)
            }
        }
    }

    // MARK: 1.96 多账号槽位（账号一 ~ 账号四，只切菱菱邦 B 账号）

    /// 切换到某个保存好的账号槽：用该槽的「手机号 + Keychain 密码」重新登录菱菱邦，
    /// 成功后 Token / 本机手机号密码 / 车辆缓存全部换成新账号的；失败则保留原账号不动。
    ///
    /// **只动 B 账号（车辆信息 / 充电 / 预约）**：A 账号（五菱控车）、蓝牙、车机绑定、
    /// 自动开关锁全部不受影响。
    func switchToSlot(id: Int, done: @escaping (Bool) -> Void) {
        guard !loggingIn else { done(false); return }
        guard let slot = Store.shared.llbSlots.first(where: { $0.id == id }) else {
            loginError = "没有这个账号槽"
            done(false)
            return
        }
        let m = slot.mobile.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !m.isEmpty else {
            loginError = "账号\(LLBSlot.cn(id)) 还没填手机号"
            done(false)
            return
        }
        let p = Keychain.get(Keychain.slotPasswordKey(id))
        guard !p.isEmpty else {
            loginError = "账号\(LLBSlot.cn(id)) 还没保存密码，请点右侧「编辑」填一次"
            done(false)
            return
        }
        loggingIn = true
        loginError = ""
        reloginNote = ""
        let label = slot.displayName
        AutoEngine.shared.log("▶ 菱菱邦切换账号：\(label)（\(LLBStore.maskMobile(m))）")
        LLBAPI.login(mobile: m, password: p) { [weak self] res in
            guard let self = self else { return }
            self.loggingIn = false
            switch res {
            case .success(let lg):
                let prev = Store.shared.llbMobile
                self.applyLogin(lg)
                Store.shared.llbMobile = m
                Keychain.set(m, for: Keychain.mobileKey)
                Keychain.set(p, for: Keychain.passwordKey)
                Store.shared.llbActiveSlot = id
                if prev != m { self.resetForNewAccount() }
                self.loginError = ""
                self.reloginNote = ""
                AutoEngine.shared.log("✓ 菱菱邦已切到 \(label)（\(LLBStore.maskMobile(m))）")
                if slot.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    self.note = "✓ 已切换到账号\(LLBSlot.cn(id))（\(LLBStore.maskMobile(m))）"
                } else {
                    self.note = "✓ 已切换到 \(label)（\(LLBStore.maskMobile(m))）"
                }
                self.refresh()
                done(true)
            case .failure(let err):
                self.loginError = "切换失败：" + err.localizedDescription
                self.note = "✗ 切换账号失败：" + err.localizedDescription
                AutoEngine.shared.log("✗ 菱菱邦切换账号失败：\(err.localizedDescription)")
                done(false)
            }
        }
    }

    /// 1.96：换到另一个菱菱邦账号后，清掉上一个账号的车辆缓存 / 能耗 / 充电里程碑 / 小组件，
    /// 避免新账号还没刷新时界面挂着旧车的读数。**不动 Token / 手机号**。
    private func resetForNewAccount() {
        status = nil
        reserve = nil
        yesterdayTrip = ""
        lastCharging = nil
        showChargeSheet = false
        estSpeedKph = 0
        ecoText = ""
        lastLat = nil
        lastLng = nil
        lastLocT = nil
        lastFetch = nil
        note = ""
        loginError = ""
        reloginNote = ""
        Store.shared.llbVin = ""
        Store.shared.llbDiaryDay = ""
        Store.shared.llbEcoDay = ""
        Store.shared.llbEcoKm = ""
        Store.shared.llbEcoKwh = ""
        Store.shared.llbEcoDriveKwh = ""
        Store.shared.llbEcoIdleKwh = ""
        Store.shared.llbEcoParkKwh = ""
        Store.shared.llbEcoStartMile = ""
        Store.shared.llbEcoLastMile = ""
        Store.shared.llbEcoLastKwh = ""
        Store.shared.llbEcoLastTs = ""
        Store.shared.llbLastCharging = ""
        Store.shared.llbChargeMilestone = 0
        // 2.11：换账号时清掉旧账号的车辆信息缓存
        Store.shared.clearLLBCache()
    }

    /// 138****1234（只露前 3 后 4）
    static func maskMobile(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.count >= 7 { return t.prefix(3) + "****" + t.suffix(4) }
        return t
    }

    /// 1.93：把一次登录拿到的凭证落盘并切到新 Token
    private func applyLogin(_ lg: LLBAPI.LLBLogin) {
        Store.shared.llbToken = lg.token
        Store.shared.llbRefreshToken = lg.refreshToken
        if let sec = Double(lg.expiresIn.trimmingCharacters(in: .whitespacesAndNewlines)), sec > 0 {
            Store.shared.llbTokenExpiresAt = Int64(Date().timeIntervalSince1970 + sec)
        } else {
            Store.shared.llbTokenExpiresAt = 0
        }
        token = lg.token
        lastFetch = nil
    }

    /// 1.93：Token 被顶掉（500009）时用已保存的手机号 + 密码（Keychain）自动重登一次再重试。
    /// `fail` 在重登失败或没有可用的账号密码时回调（调用方可把按钮状态收掉）。
    private func reloginThen(retry: @escaping () -> Void, fail: (() -> Void)? = nil) {
        guard !relogging else { fail?(); return }
        let m = Store.shared.llbMobile.trimmingCharacters(in: .whitespacesAndNewlines)
        let p = Keychain.get(Keychain.passwordKey)
        guard !m.isEmpty, !p.isEmpty else {
            reloginNote = "登录已过期（请输入账号密码重新登录）"
            note = "✗ 登录已过期，请在下方用「账号密码」重新登录"
            AutoEngine.shared.log("✗ 菱菱邦 Token 失效，且本机没有保存账号密码，需手动重新登录")
            fail?()
            return
        }
        relogging = true
        reloginNote = "登录已过期，正在自动重新登录…"
        AutoEngine.shared.log("▶ 菱菱邦 Token 失效（500009），尝试用保存的手机号密码自动重登")
        LLBAPI.login(mobile: m, password: p) { [weak self] res in
            guard let self = self else { return }
            self.relogging = false
            switch res {
            case .success(let lg):
                self.applyLogin(lg)
                self.reloginNote = "登录已过期，已自动重新登录"
                AutoEngine.shared.log("✓ 菱菱邦自动重新登录成功")
                retry()
            case .failure(let err):
                self.reloginNote = "自动重新登录失败：" + err.localizedDescription
                self.note = "✗ 自动重新登录失败：" + err.localizedDescription
                AutoEngine.shared.log("✗ 菱菱邦自动重新登录失败：" + err.localizedDescription)
                fail?()
            }
        }
    }

    /// 断开并清掉本机保存的账号信息（Token / 手机号 / Keychain 里的密码 / 小组件读数）
    /// 1.96：保存好的账号槽（账号一~四）**不删**，断开后还能在设置里点一下切回来。
    func logout() {
        stopPolling()
        setToken("")
        Keychain.delete(Keychain.mobileKey)
        Keychain.delete(Keychain.passwordKey)
        Store.shared.llbMobile = ""
        Store.shared.llbActiveSlot = 0
        Store.shared.llbDiaryDay = ""
        Store.shared.llbEcoDay = ""
        Store.shared.llbLastCharging = ""
        Store.shared.llbChargeMilestone = 0
        reloginNote = ""
    }

    /// 页面出现时调：没读过或超过当前档位间隔就自动读一次
    /// （1.93：车机约 10 秒一帧，以前 120 秒太旧；2.03：车辆信息页 10 秒，其它页面 60 秒）
    func refreshIfStale() {
        guard configured, !loading else { return }
        if status != nil, let t = lastFetch, Date().timeIntervalSince(t) < pollInterval { return }
        refresh()
    }

    /// 2.03：车辆信息页 onAppear / onDisappear 调 —— 进入详情页切 10 秒档，离开切回 60 秒档。
    /// 正在轮询就按新档位重建定时器；在后台（定时器已停）不用管，回前台 `startPolling()` 会按当前档位建。
    func setDetailVisible(_ on: Bool) {
        guard detailVisible != on else { return }
        detailVisible = on
        if pollTimer != nil {
            stopPolling()
            startPolling()
        }
    }

    /// 2.03：前台轮询 —— 车辆信息页 10 秒一帧；其它页面 60 秒一帧。
    /// 只在 App 前台跑，进后台由 `SXKCApp` 调 `stopPolling()` 停掉，不偷跑网络。
    /// 不看蓝牙 / 通道模式：菱菱邦 B 账号和蓝牙无关，只要 App 在前台就按页面档位刷。
    func startPolling() {
        // 已有定时器且档位没变就不重建
        if let t = pollTimer, abs(t.timeInterval - pollInterval) < 0.5 { return }
        stopPolling()
        let t = Timer.scheduledTimer(withTimeInterval: pollInterval, repeats: true) { [weak self] _ in
            guard let self = self else { return }
            guard self.configured, !self.loading else { return }
            self.refresh()
        }
        t.tolerance = 3
        pollTimer = t
    }

    func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    /// 读车辆信息 + 昨日里程 + 预约充电，全部拿完一次性提交（1.87）。
    ///
    /// 以前是 `status` 先到先赋值、`yesterdayTrip` 和 `reserve` 再各来一次：
    /// 卡片会在同一秒里被重算三四遍，主页刷新时「车辆信息」标题和数字叠在一起闪。
    /// 现在三个请求都回来后才动 `@Published`，界面只重绘一次。
    func refresh() {
        guard configured, !loading else { return }
        loading = true
        note = ""
        // 2.33：读回能耗历史（冷启动 / 每次刷新都同步，供能耗页展示）
        energyHistory = Store.shared.loadEnergyHistory()
        // 2.35：读回充电记录
        chargeRecords = Store.shared.loadChargeRecords()
        let tk = token
        LLBAPI.fetchStatus(token: tk) { [weak self] res in
            guard let self = self else { return }
            switch res {
            case .failure(let err):
                self.loading = false
                if LLBAPI.isSessionExpired(err) {
                    // 1.93：Token 被别处登录顶掉（500009）→ 用本机保存的手机号密码自动重登一次再重试
                    self.note = "登录已过期，正在自动重新登录…"
                    self.reloginThen(retry: { [weak self] in self?.refresh() })
                } else {
                    self.note = "✗ " + err.localizedDescription
                }
            case .success(let st):
                if !st.vin.isEmpty { Store.shared.llbVin = st.vin }
                let v = st.vin.isEmpty ? Store.shared.llbVin : st.vin
                if v.isEmpty {
                    self.commit(st: st, trip: "", rv: nil, keepReserve: true,
                                note: "✓ 车辆信息已更新（没拿到 VIN，预约未读）")
                    return
                }
                LLBAPI.fetchYesterday(token: tk, vin: v) { r3 in
                    var trip = ""
                    if case .success(let t) = r3 { trip = t }
                    LLBAPI.fetchReserve(token: tk, vin: v) { r2 in
                        switch r2 {
                        case .failure(let err):
                            self.commit(st: st, trip: trip, rv: nil, keepReserve: true,
                                        note: "✓ 车辆信息已更新 · 预约读取失败：" + err.localizedDescription)
                        case .success(let rv):
                            self.commit(st: st, trip: trip, rv: rv, keepReserve: false,
                                        note: "✓ 已更新")
                        }
                    }
                }
            }
        }
    }

    /// 一次性提交一次刷新结果（主线程回调里调）。
    private func commit(st: LLBStatus, trip: String, rv: LLBReserve?, keepReserve: Bool, note: String) {
        let prevCollect = status?.collectTime ?? ""
        if !trip.isEmpty || !keepReserve { yesterdayTrip = trip }
        if let rv = rv { reserve = rv }
        status = st
        lastFetch = Date()
        loading = false
        // 2.11：刷新成功后写本地缓存，下次冷启动直接显示，不再闪「读取中」
        Store.shared.saveLLBStatus(st)
        if let rv = rv { Store.shared.saveLLBReserve(rv) }
        // 1.93：刷新结论对齐真实采集时间（车机约 10 秒一帧，偶发 20 秒同帧）
        var finalNote = note
        if note == "✓ 已更新" {
            let t = LLBStore.shortClock(st.collectTime)
            if !prevCollect.isEmpty && prevCollect == st.collectTime {
                finalNote = "✓ 已是最新（车机更新 " + t + "，约 10 秒一帧）"
            } else {
                finalNote = "✓ 已更新（更新 " + t + "）"
            }
        }
        self.note = finalNote
        // 1.93：充电全流程提醒 / 里程写日记 / 今日能耗 / GPS 估算车速
        handleCharging(st)
        handleMileageDiary(st)
        handleEnergy(st)
        handleSpeed(st)
        // 充电状态「没充 → 充电中」才自动弹充电详情；已在充电时刷新不重复弹
        let now = st.isCharging
        if now && lastCharging != true {
            showChargeSheet = true
        }
        lastCharging = now
    }

    // MARK: 1.93 派生数据（充电通知 / 能耗 / 日记 / 车速）

    static func shortClock(_ s: String) -> String {
        let parts = s.split(separator: " ")
        if parts.count >= 2 {
            let t = String(parts[1])
            return t.count >= 8 ? String(t.prefix(8)) : t
        }
        return s.isEmpty ? "—" : s
    }

    static func groupedKm(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let n = Int(t) else { return t.isEmpty ? "—" : t }
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.groupingSeparator = ","
        f.usesGroupingSeparator = true
        return f.string(from: NSNumber(value: n)) ?? t
    }

    private static func parseCollect(_ s: String) -> Date? {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { return nil }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f.date(from: t)
    }

    private static func haversine(_ la1: Double, _ lo1: Double, _ la2: Double, _ lo2: Double) -> Double {
        let r = 6371000.0
        let p1 = la1 * Double.pi / 180.0
        let p2 = la2 * Double.pi / 180.0
        let dp = (la2 - la1) * Double.pi / 180.0
        let dl = (lo2 - lo1) * Double.pi / 180.0
        let a = sin(dp / 2) * sin(dp / 2) + cos(p1) * cos(p2) * sin(dl / 2) * sin(dl / 2)
        return 2.0 * r * asin(min(1.0, sqrt(max(0.0, a))))
    }

    /// 1.93：充电全流程提醒 —— 开始 / 80% / 90% / 100% / 停止（含异常停止）。
    /// 只在状态真的翻转时提醒（冷启动时已在充电不会乱弹）。
    private func handleCharging(_ st: LLBStatus) {
        let store = Store.shared
        let now = st.isCharging
        let socText = st.soc.trimmingCharacters(in: .whitespacesAndNewlines)
        let soc = Double(socText)
        let socLabel = soc.map { String(format: "%.0f%%", $0) } ?? "—"
        let prevS = store.llbLastCharging
        let prev: Bool? = prevS == "1" ? true : (prevS == "0" ? false : nil)

        // 开始充电
        if now && prev == false {
            store.llbChargeMilestone = 0
            // 2.33：记录充电开始时的剩余度数锚点，供「充入度数」估算
            store.energyChargeStartKwh = st.remainingEnergy.trimmingCharacters(in: .whitespacesAndNewlines)
            // 2.35：记录本次充电锚点（开始时刻 + 车机坐标），结束充电时生成充电记录
            chargeStartAt = Int64(Date().timeIntervalSince1970)
            chargeStartKwh = Double(st.remainingEnergy.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            chargeStartLat = Double(st.lat.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            chargeStartLng = Double(st.lng.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            // 2.48：插枪开始充电就立刻落盘一条「进行中」记录（endAt=0），
            // 用户边充边能在充电记录列表里看到这一条，不再等拔枪才出现。
            startChargeRecord()
            Notify.shared.chargeEvent(title: "开始充电",
                                      body: "当前电量 \(socLabel)，车辆已开始给动力电池充电")
            AutoEngine.shared.log("· 充电开始 · 电量 \(socLabel)")
        } else if now && chargeStartAt == 0 {
            // 2.53：冷启动 / 状态残留时已在充电（prev 不是 false，没走上面的翻转分支），
            // 补一个充电锚点。否则结束充电时 finishChargeRecord 因 chargeStartAt==0 直接
            // return，这条充电记录就永远丢掉了（充电度数统计却正常，造成「统计有数、记录为空」）。
            if store.energyChargeStartKwh.isEmpty {
                store.energyChargeStartKwh = st.remainingEnergy.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            chargeStartAt = Int64(Date().timeIntervalSince1970)
            chargeStartKwh = Double(store.energyChargeStartKwh) ?? 0
            chargeStartLat = Double(st.lat.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            chargeStartLng = Double(st.lng.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            startChargeRecord()
            AutoEngine.shared.log(String(format: "· 充电记录补锚点 · 起始 %.2f 度", chargeStartKwh))
        }
        // 结束 / 充满
        if !now && prev == true {
            // 2.33：充入度数 = 结束读数 − 开始读数，累加进当日
            let startS = store.energyChargeStartKwh
            let endS = st.remainingEnergy.trimmingCharacters(in: .whitespacesAndNewlines)
            var gained = 0.0
            if let sv = Double(startS), let ev = Double(endS), ev > sv {
                gained = ev - sv
                if gained >= 0.01 && gained <= 100 {
                    addChargedKwh(gained)
                }
            }
            // 2.65：先记下「充电中那条记录已有的费用」。用户若在充电过程中手动填过费用，
            // setChargeCost 已经把金额计进了当日费用；结束时只能补「新费用 − 旧费用」的差额，
            // 不能再无条件把自动估价再加一遍（旧逻辑会导致手填金额 + 自动估价两份都进当日费用）。
            let recId = String(chargeStartAt)
            let prevCost = Store.shared.loadChargeRecords().first(where: { $0.id == recId })?.cost ?? 0
            // 2.35：落盘一条充电记录（结束读数、充入度数、位置；没手填过费用则按均价自动估价）
            finishChargeRecord(startKwh: chargeStartKwh,
                               endKwh: Double(endS) ?? 0,
                               gained: gained,
                               lat: chargeStartLat, lng: chargeStartLng)
            // 2.65：当日充电费用按差额只补一次，保证「今日充电费用」与充电记录合计对得上。
            if let rec = Store.shared.loadChargeRecords().first(where: { $0.id == recId }) {
                let delta = rec.cost - prevCost
                if abs(delta) > 0.004,
                   Diary.ymd(Date(timeIntervalSince1970: TimeInterval(rec.startAt))) == Diary.ymd(Date()) {
                    addChargedCost(delta)
                }
            }
            chargeStartAt = 0
            chargeStartKwh = 0
            chargeStartLat = 0
            chargeStartLng = 0
            store.energyChargeStartKwh = ""
            let m = store.llbChargeMilestone
            if (soc ?? 0) >= 99 || m >= 100 {
                Notify.shared.chargeEvent(title: "充电完成", body: "电量已充满（\(socLabel)）")
                AutoEngine.shared.log("· 充电完成 · 电量 \(socLabel)")
            } else {
                Notify.shared.chargeEvent(title: "充电已停止",
                                          body: "当前电量 \(socLabel)。若不是你手动停止或到达预约上限，请检查充电枪／车桩。")
                AutoEngine.shared.log("· 充电停止 · 电量 \(socLabel)")
            }
            store.llbChargeMilestone = 0
        }
        // 充电中的里程碑
        if now, let v = soc {
            var m = store.llbChargeMilestone
            if v >= 100 && m < 100 {
                m = 100
                Notify.shared.chargeEvent(title: "已充满 100%", body: "电量已到 100%，可以拔枪了")
                AutoEngine.shared.log("· 充电到 100%")
            }
            if v >= 90 && m < 90 {
                m = 91
                Notify.shared.chargeEvent(title: "电量已达 90%", body: "当前电量 \(socLabel)")
                AutoEngine.shared.log("· 充电到 90%")
            }
            if v >= 80 && m < 80 {
                m = 80
                Notify.shared.chargeEvent(title: "电量已达 80%", body: "当前电量 \(socLabel)")
                AutoEngine.shared.log("· 充电到 80%")
            }
            store.llbChargeMilestone = m
        }
        let flag = now ? "1" : "0"
        if prevS != flag { store.llbLastCharging = flag }
    }

    /// 2.33：把本次充入的度数累加进「当日充电度数」。跨天自动清零重计。
    /// 只在充电结束（拔枪/充满）时调用，gained 单位 kWh。
    private func addChargedKwh(_ gained: Double) {
        let store = Store.shared
        let day = Diary.ymd(Date())
        if store.energyChargeDay != day {
            store.energyChargeDay = day
            store.energyChargeDayKwh = "0"
        }
        let cur = Double(store.energyChargeDayKwh) ?? 0
        store.energyChargeDayKwh = String(format: "%.2f", cur + gained)
        AutoEngine.shared.log(String(format: "· 充电度数 +%.2f 度（当日累计 %.2f 度）", gained, cur + gained))
    }

    /// 2.34：手动填写充电费用。累加进「当日充电费用」，跨天自动清零重计，cost 单位元。
    func addChargedCost(_ cost: Double) {
        let store = Store.shared
        let day = Diary.ymd(Date())
        if store.energyChargeDay != day {
            store.energyChargeDay = day
            store.energyChargeDayCost = "0"
        }
        let cur = Double(store.energyChargeDayCost) ?? 0
        store.energyChargeDayCost = String(format: "%.2f", cur + cost)
        // 立即归档到今天，让能耗统计页 / 汇总立刻可见
        archiveTodayEnergy()
        AutoEngine.shared.log(String(format: "· 充电费用 +%.2f 元（当日累计 %.2f 元）", cost, cur + cost))
    }

    // MARK: - 2.35 充电记录（每次充电一条）

    /// 2.48：插枪开始充电时立刻落盘一条「进行中」记录（endAt=0），
    /// 让用户在充电过程中就能在充电记录列表看到这一条，不再等拔枪才出现。
    /// 只记「开始时刻 / 开始剩余度数 / 坐标」；结束读数、充入度数、结束时刻由结束时的
    /// `finishChargeRecord` 回填。
    private func startChargeRecord() {
        guard chargeStartAt > 0 else { return }
        let rec = ChargeRecord(id: String(chargeStartAt),
                               startAt: chargeStartAt,
                               endAt: 0,            // 0 = 还在充
                               startKwh: chargeStartKwh,
                               endKwh: 0,
                               gainedKwh: 0,
                               cost: 0,
                               lat: chargeStartLat, lng: chargeStartLng,
                               place: "",
                               chargeType: 0)
        Store.shared.upsertChargeRecord(rec)
        chargeRecords = Store.shared.loadChargeRecords()
        AutoEngine.shared.log(String(format: "· 充电记录已开 · 起始 %.2f 度", chargeStartKwh))
    }

    /// 2.55：当前平均电价（元/度）= 已有充电记录的累计费用 ÷ 累计充入度数。
    /// 结束充电 / 补录时用它自动算「本次费用」，这样电价随真实充电记录动态收敛。
    /// 2.61：还没有任何有效充电记录时，返回初始种子 0.65（实车 20.7 度 ≈ 13.455 元）。
    /// 2.65：只统计用户「手动确认过费用」的记录（costSource == 1）。程序按均价自动估价的记录
    /// 不再反过来喂给均价 —— 否则均价永远锁死在 0.65，用户填的真实金额也拉不动它。
    private func currentAvgPrice() -> Double {
        let records = chargeRecords.filter { $0.gainedKwh > 0 && $0.cost > 0 && $0.costConfirmed }
        let totalKwh = records.reduce(0) { $0 + $1.gainedKwh }
        let totalCost = records.reduce(0) { $0 + $1.cost }
        guard totalKwh > 0, totalCost > 0 else { return 0.65 }
        return totalCost / totalKwh
    }

    /// 充电结束时回填「进行中」记录（结束读数 / 充入度数 / 结束时刻），并按车机坐标反查地名。
    /// 若开始那帧没落盘（冷启动时已在充电、prev==nil 没触发 startChargeRecord），则退回直接新建一条。
    private func finishChargeRecord(startKwh: Double, endKwh: Double, gained: Double,
                                    lat: Double, lng: Double) {
        guard chargeStartAt > 0 else { return }
        let endAt = Int64(Date().timeIntervalSince1970)
        // 2.37：按平均功率自动判快慢充（充入度数 ÷ 时长），阈值 20kW
        let type = chargeType(byPowerOf: gained, from: chargeStartAt, to: endAt)
        let id = String(chargeStartAt)

        var list = Store.shared.loadChargeRecords()
        if let i = list.firstIndex(where: { $0.id == id }) {
            // 已有「进行中」记录，回填结束信息（保留用户可能已填的费用与充电方式）
            list[i].endAt = endAt
            list[i].endKwh = endKwh
            list[i].gainedKwh = gained
            // 2.55：费用 = 充入度数 × 当前平均电价，自动算。用户若在充电过程中手动填过费用则保留不覆盖。
            if list[i].cost <= 0, gained > 0 {
                list[i].cost = gained * currentAvgPrice()
            }
            if list[i].chargeType == 0 && type == 1 {
                list[i].chargeType = 1
            }
            Store.shared.saveChargeRecords(list)
            chargeRecords = list
            AutoEngine.shared.log(String(format: "· 充电记录已存 · 充入 %.2f 度（%.2f→%.2f）· %@",
                                         gained, startKwh, endKwh, type == 1 ? "快充" : "慢充"))
            // 反查地名（有坐标才查）
            resolveChargePlace(recordId: id, lat: lat, lng: lng)
        } else {
            // 兜底：开始帧没落盘（冷启动已在充电），直接新建完整记录
            let rec = ChargeRecord(id: id,
                                   startAt: chargeStartAt,
                                   endAt: endAt,
                                   startKwh: startKwh,
                                   endKwh: endKwh,
                                   gainedKwh: gained,
                                   cost: gained > 0 ? gained * currentAvgPrice() : 0,
                                   lat: lat, lng: lng,
                                   place: "",
                                   chargeType: type)
            Store.shared.upsertChargeRecord(rec)
            chargeRecords = Store.shared.loadChargeRecords()
            AutoEngine.shared.log(String(format: "· 充电记录已存 · 充入 %.2f 度（%.2f→%.2f）· %@",
                                         gained, startKwh, endKwh, type == 1 ? "快充" : "慢充"))
            resolveChargePlace(recordId: id, lat: lat, lng: lng)
        }
    }

    /// 2.37：按平均充电功率判快慢充（1=快充，0=慢充）。功率 = 度数 kWh / 时长小时。
    /// 阈值 20kW：高于等于判快充。时长异常（<1分钟）时判慢充兜底。
    private func chargeType(byPowerOf gained: Double, from startAt: Int64, to endAt: Int64) -> Int {
        let sec = endAt - startAt
        guard gained > 0, sec >= 60 else { return 0 }
        let hours = Double(sec) / 3600.0
        let kw = gained / hours
        return kw >= 20.0 ? 1 : 0
    }

    /// 2.37：手动改某条充电记录的充电方式（0=慢充，1=快充）。
    func setChargeType(recordId: String, type: Int) {
        var list = Store.shared.loadChargeRecords()
        if let i = list.firstIndex(where: { $0.id == recordId }) {
            list[i].chargeType = (type == 1) ? 1 : 0
            Store.shared.saveChargeRecords(list)
            chargeRecords = list
        }
    }

    /// 给某条充电记录反查地名并回填（高德 regeo，GCJ-02）。
    private func resolveChargePlace(recordId: String, lat: Double, lng: Double) {
        guard Geo.valid(lat, lng) else { return }
        let key = Store.shared.amapKey
        guard !key.isEmpty else { return }
        let p = MapGeo.display(lat: lat, lng: lng)
        let url = "https://restapi.amap.com/v3/geocode/regeo?key=\(key)"
            + "&location=\(String(format: "%.6f,%.6f", p.longitude, p.latitude))"
            + "&extensions=base&radius=200&output=json"
        guard let u = URL(string: url) else { return }
        URLSession.shared.dataTask(with: u) { [weak self] data, _, _ in
            guard let self = self, let data = data,
                  let any = try? JSONSerialization.jsonObject(with: data),
                  let obj = any as? [String: Any],
                  let re = obj["regeocode"] as? [String: Any],
                  let addr = (re["formatted_address"] as? String), !addr.isEmpty else { return }
            DispatchQueue.main.async {
                var list = Store.shared.loadChargeRecords()
                if let i = list.firstIndex(where: { $0.id == recordId }) {
                    list[i].place = addr
                    Store.shared.saveChargeRecords(list)
                    self.chargeRecords = list
                }
            }
        }.resume()
    }

    /// 2.35：给某条充电记录填 / 改费用（按次）。
    /// 2.54：改费用时按「旧值→新值」的差值同步调整当日充电费用累计，避免两边对不上。
    func setChargeCost(recordId: String, cost: Double) {
        var list = Store.shared.loadChargeRecords()
        if let i = list.firstIndex(where: { $0.id == recordId }) {
            let oldCost = list[i].cost
            let newCost = max(0, cost)
            list[i].cost = newCost
            // 2.65：用户亲手填写的金额 = 已确认，参与平均电价计算；清成 0 则退回未确认。
            list[i].costSource = newCost > 0 ? 1 : 0
            Store.shared.saveChargeRecords(list)
            chargeRecords = list
            // 仅当这条记录属于「今天」时，才把差额反映进当日费用累计。
            let recordDay = Diary.ymd(Date(timeIntervalSince1970: TimeInterval(list[i].startAt)))
            if recordDay == Diary.ymd(Date()), abs(newCost - oldCost) > 0.004 {
                addChargedCost(newCost - oldCost)
            }
            AutoEngine.shared.log(String(format: "· 充电记录费用 ¥%.2f（手动确认）", newCost))
        }
    }

    /// 2.53：删除某条充电记录（补错 / 重复时用）。
    /// 2.65：删的是「今天」的记录时，同步把它的度数 / 费用从当日累计里扣回去，避免两处对不上。
    func deleteChargeRecord(recordId: String) {
        var list = Store.shared.loadChargeRecords()
        if let rec = list.first(where: { $0.id == recordId }),
           Diary.ymd(Date(timeIntervalSince1970: TimeInterval(rec.startAt))) == Diary.ymd(Date()) {
            if rec.gainedKwh > 0 { addChargedKwh(-rec.gainedKwh) }
            if rec.cost > 0 { addChargedCost(-rec.cost) }
        }
        list.removeAll { $0.id == recordId }
        Store.shared.saveChargeRecords(list)
        chargeRecords = list
        AutoEngine.shared.log("· 充电记录已删除 · id \(recordId)")
    }

    /// 2.53：清空「非今天」的充电记录，只留今天。返回删除条数。
    @discardableResult
    func clearChargeRecordsExceptToday() -> Int {
        let n = Store.shared.clearChargeRecordsExceptToday()
        chargeRecords = Store.shared.loadChargeRecords()
        AutoEngine.shared.log("· 充电记录已清空 \(n) 条历史")
        return n
    }

    /// 2.53：清空「非今天」的能耗历史，只留今天。返回删除天数。
    @discardableResult
    func clearEnergyHistoryExceptToday() -> Int {
        let n = Store.shared.clearEnergyHistoryExceptToday()
        energyHistory = Store.shared.loadEnergyHistory()
        AutoEngine.shared.log("· 能耗历史已清空 \(n) 天")
        return n
    }

    /// 2.54：一键清空全部能耗 + 充电数据，并同步内存态（energyHistory / chargeRecords）。
    func clearAllEnergyData() {
        Store.shared.clearAllEnergyData()
        energyHistory = Store.shared.loadEnergyHistory()
        chargeRecords = Store.shared.loadChargeRecords()
        AutoEngine.shared.log("· 已清空全部能耗与充电数据")
    }

    /// 2.36：手动补录一次充电（冷启动没采到读数时的兜底）。
    /// 用户填日期、充入度数、费用（可选）、位置（可选）、充电方式，落盘一条记录进充电记录列表。
    func addChargeRecord(startAt: Int64, gainedKwh: Double, cost: Double,
                         lat: Double, lng: Double, place: String, chargeType: Int = 0) {
        guard gainedKwh > 0 else { return }
        // 2.55：没填费用时按「当前平均电价 × 度数」自动算；填了就用填的。
        let finalCost = cost > 0 ? cost : gainedKwh * currentAvgPrice()
        // 2.65：手动填了费用 → 已确认（costSource=1），参与平均电价；没填走了估价 → 未确认（0）。
        let rec = ChargeRecord(id: String(startAt),
                               startAt: startAt,
                               endAt: startAt,   // 补录没有精确结束时间，用开始时间占位
                               startKwh: 0,
                               endKwh: gainedKwh, // 让 kwh 兜底能取到值
                               gainedKwh: gainedKwh,
                               cost: finalCost,
                               lat: lat, lng: lng,
                               place: place,
                               chargeType: chargeType,
                               costSource: cost > 0 ? 1 : 0)
        Store.shared.upsertChargeRecord(rec)
        chargeRecords = Store.shared.loadChargeRecords()
        // 2.54：补录「今天」的充电时，度数/费用同步累加进当日累计，让能耗统计与充电记录对得上。
        // 补历史某天则不动当日累计（历史已归档，避免重复计入）。
        let recordDay = Diary.ymd(Date(timeIntervalSince1970: TimeInterval(startAt)))
        if recordDay == Diary.ymd(Date()) {
            addChargedKwh(gainedKwh)
            if finalCost > 0 { addChargedCost(finalCost) }
        }
        AutoEngine.shared.log(String(format: "· 补录充电 %.2f 度 ¥%.2f", gainedKwh, finalCost))
    }

    /// 1.93：昨日行驶里程 + 总里程写进使用日记（每天一条，走 AutoEngine.log 落盘）
    private func handleMileageDiary(_ st: LLBStatus) {
        let store = Store.shared
        let day = Diary.ymd(Date())
        let mile = st.mileage.trimmingCharacters(in: .whitespacesAndNewlines)

        // 2.44：总里程表每日快照 —— 每次拿到 B 总里程就读一条（同日覆盖成最新），
        // 历史轨迹页用「相邻两天快照差值」还原某天跑了多远。不依赖 trip 是否为空。
        if let odo = Double(mile), odo > 0 {
            store.upsertMileageSnapshot(MileageSnapshot(day: day, odo: odo))
        }

        guard store.llbDiaryDay != day else { return }
        let trip = yesterdayTrip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trip.isEmpty else { return }
        var parts: [String] = ["昨日行驶 " + trip + " km"]
        if !mile.isEmpty { parts.append("总里程 " + LLBStore.groupedKm(mile) + " km") }
        AutoEngine.shared.log("· 车辆里程：" + parts.joined(separator: " · "))
        store.llbDiaryDay = day
    }

    /// 1.93：今日能耗统计 —— 用「总里程增量」对「剩余电量度数（kWh）降幅」算，
    /// 剩余度数每 0.1 度一档、总里程整数公里，2.66 起短途需累计到 3 km 才显示百公里电耗。
    /// 2.33：每日结果归档进 `energyHistory`（永久保留），充电度数另由 handleCharging 估算累加。
    /// 2.58：耗电按「车有没有动」拆成两本账 ——
    ///   · 行驶耗电 driveKwh（里程上涨时的电量降幅）→ 百公里电耗只用它算；
    ///   · 怠速耗电 idleKwh（车没动时的耗电：瞬时功耗积分优先，间隔断了退回电量降幅）→ 单独展示。
    ///   总耗电 = 行驶 + 怠速，仍写回 `llbEcoKwh` 保持「耗电」格子和导出不变。
    /// 2.64：① 车没动再分两本：READY 上电（isPowered）→ 怠速耗电；熄火停放 → 驻车耗电 parkKwh，
    ///        熄火停放不再算怠速；总耗电 = 行驶 + 怠速 + 驻车。
    ///      ② 电量差改为带符号累计：下降记正、回升记负（扣减），不再「只计降幅不计回升」。
    private func handleEnergy(_ st: LLBStatus) {
        let store = Store.shared
        let day = Diary.ymd(Date())
        let mile = st.mileage.trimmingCharacters(in: .whitespacesAndNewlines)
        let kwhRaw = st.remainingEnergy.trimmingCharacters(in: .whitespacesAndNewlines)
        // 2.58：本帧车机采集时刻（秒），给怠速瞬时功耗积分算间隔用；解析不到记 0
        let collectTS: Int64 = LLBStore.parseCollect(st.collectTime).map { Int64($0.timeIntervalSince1970) } ?? 0
        let tsStr: String = collectTS > 0 ? String(collectTS) : ""
        if store.llbEcoDay != day {
            // 2.60：先给上一天收尾 —— 把「昨天最后一次读数 → 本帧读数」之间的总里程差补记到昨天，
            // 再开启今天、把本帧总里程立为今天的起点里程（llbEcoStartMile）。
            closePreviousEnergyDay(prevDay: store.llbEcoDay,
                                   prevMile: store.llbEcoLastMile,
                                   prevKwh: store.llbEcoLastKwh,
                                   prevTs: store.llbEcoLastTs,
                                   curMile: mile, curKwh: kwhRaw, charging: st.isCharging)
            store.llbEcoDay = day
            store.llbEcoKm = "0"
            store.llbEcoKwh = "0"
            store.llbEcoDriveKwh = "0"
            store.llbEcoIdleKwh = "0"
            store.llbEcoParkKwh = "0"
            store.llbEcoStartMile = mile
            store.llbEcoLastMile = mile
            store.llbEcoLastKwh = kwhRaw
            store.llbEcoLastTs = tsStr
        } else {
            // 2.58：从旧版本升级上来的当天数据 —— 已有总耗电但还没拆分，先整体算作行驶耗电
            // 2.64：三项拆分键全空才视为未拆分（老数据补齐 parkKwh = "0"）
            if store.llbEcoDriveKwh.isEmpty && store.llbEcoIdleKwh.isEmpty && store.llbEcoParkKwh.isEmpty {
                store.llbEcoDriveKwh = store.llbEcoKwh.isEmpty ? "0" : store.llbEcoKwh
                store.llbEcoIdleKwh = "0"
                store.llbEcoParkKwh = "0"
            }
            var skipFrame = false
            // 2.60：今天的起点里程还没立（llbEcoStartMile 为空）—— 两种情况：
            //   a) rolloverIfNeeded 已提前把日期滚到今天：先给昨天收尾，再把本帧立为起点；本帧不再累加。
            //   b) 2.60 升级当天（锚点本来就是今天的帧）：用「当前总里程 − 已累计里程」反推起点，本帧照常累加。
            if store.llbEcoStartMile.isEmpty {
                let anchorTS = Int64(store.llbEcoLastTs) ?? 0
                let anchorToday = anchorTS > 0 && Diary.ymd(Date(timeIntervalSince1970: TimeInterval(anchorTS))) == day
                if anchorToday {
                    if let cm = Double(mile) {
                        let acc = Double(store.llbEcoKm) ?? 0
                        store.llbEcoStartMile = String(format: "%.1f", max(0, cm - acc))
                    }
                } else {
                    let yDate = Calendar.current.date(byAdding: .day, value: -1, to: Date()) ?? Date()
                    closePreviousEnergyDay(prevDay: Diary.ymd(yDate),
                                           prevMile: store.llbEcoLastMile,
                                           prevKwh: store.llbEcoLastKwh,
                                           prevTs: store.llbEcoLastTs,
                                           curMile: mile, curKwh: kwhRaw, charging: st.isCharging)
                    store.llbEcoStartMile = mile
                    store.llbEcoLastMile = mile
                    store.llbEcoLastKwh = kwhRaw
                    store.llbEcoLastTs = tsStr
                    skipFrame = true
                }
            }
            if !skipFrame {
                if st.isCharging {
                    // 充电中剩余度数上涨 → 重设锚点，别把充进去的电算成耗电/怠速
                    store.llbEcoLastMile = mile
                    store.llbEcoLastKwh = kwhRaw
                    store.llbEcoLastTs = tsStr
                } else if let m = Double(mile), let k = Double(kwhRaw) {
                    let lm = Double(store.llbEcoLastMile.trimmingCharacters(in: .whitespacesAndNewlines))
                    let lk = Double(store.llbEcoLastKwh.trimmingCharacters(in: .whitespacesAndNewlines))
                    if let lmv = lm, let lkv = lk {
                        // 2.54：里程与耗电拆开分别累加。
                        // 2.58：耗电再按 dm 分流：dm > 0 记行驶耗电；dm == 0 记怠速耗电。
                        // 2.64：① dm == 0 再按是否 READY 上电分：上电 → 怠速；熄火停放 → 驻车（不算怠速）。
                        //      ② 电量差带符号：下降记正（耗电）、回升记负（扣减），不再只计降幅不计回升。
                        let dm = m >= lmv ? m - lmv : 0
                        let signedK = lkv - k   // 正 = 电量下降（耗电）；负 = 电量回升（扣减）
                        // 单帧读数抖动保护：里程一次跳 >100km 或电量一次跳 >20 度视为异常，忽略。
                        let safeM = dm <= 100
                        let safeK = abs(signedK) <= 20
                        let km = (Double(store.llbEcoKm) ?? 0) + (safeM ? dm : 0)
                        var drive = Double(store.llbEcoDriveKwh) ?? 0
                        var idle = Double(store.llbEcoIdleKwh) ?? 0
                        var park = Double(store.llbEcoParkKwh) ?? 0
                        if dm > 0 {
                            // 车在动：本段电量变化全部算行驶耗电（回升则扣减）
                            if safeM && safeK { drive += signedK }
                        } else if safeK {
                            if st.isPowered {
                                // READY 上电且没动 = 怠速：优先瞬时功耗积分；回升时不积分，直接扣减
                                if signedK < 0 {
                                    idle += signedK
                                } else {
                                    idle += idleEnergyThisFrame(st, deltaKwh: signedK, nowTS: collectTS)
                                }
                            } else {
                                // 熄火停放（未上电）= 驻车：只按电量净变化（带符号），不算怠速
                                park += signedK
                            }
                        }
                        // 回升扣减最多扣到 0，累计不出现负数
                        drive = max(0, drive)
                        idle = max(0, idle)
                        park = max(0, park)
                        store.llbEcoKm = String(format: "%.1f", km)
                        store.llbEcoDriveKwh = String(format: "%.3f", drive)
                        store.llbEcoIdleKwh = String(format: "%.3f", idle)
                        store.llbEcoParkKwh = String(format: "%.3f", park)
                        store.llbEcoKwh = String(format: "%.3f", drive + idle + park)
                    }
                    store.llbEcoLastMile = mile
                    store.llbEcoLastKwh = kwhRaw
                    store.llbEcoLastTs = tsStr
                }
            }
        }
        let km = Double(store.llbEcoKm) ?? 0
        let drive = Double(store.llbEcoDriveKwh) ?? 0
        let idle = Double(store.llbEcoIdleKwh) ?? 0
        let park = Double(store.llbEcoParkKwh) ?? 0
        let used = drive + idle + park
        if km >= EnergyDay.minKmForPer100 && drive > 0 {
            ecoText = String(format: "今日 %.0f km · 行驶 %.1f 度 · 怠速 %.1f 度 · 驻车 %.1f 度 · 百公里 %.1f 度", km, drive, idle, park, drive / km * 100)
        } else if used > 0 {
            ecoText = String(format: "今日已用电 %.1f 度（行驶满 %.0f km 后显示百公里电耗）", used, EnergyDay.minKmForPer100)
        } else {
            ecoText = ""
        }
        // 2.33：归档今天（里程/耗电/充电/费用）到历史。充电度数取当日已累计值。
        archiveTodayEnergy()
        // 2.48/2.50：追加一条车辆状态快照（能耗 + 电压/电流/SOC/温度/充电/锁/上电/坐标）。
        // 节流在 Store.appendStatusSample 里做（10 分钟一条），这里只负责喂数。
        // 让「车辆状态历史」能长期本地保存 —— B 账号云端不保留历史，只有这么存。
        if let k = Double(kwhRaw) {
            var s = EnergySample(ts: Int64(Date().timeIntervalSince1970),
                                 kwh: k,
                                 odo: Double(mile) ?? 0)
            s.voltage = Double(st.voltage.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            s.current = Double(st.current.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            s.soc = Double(st.soc.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            s.range = Double(st.range.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            s.batteryTemp = Double(st.batteryTemp.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            s.motorTemp = Double(st.motorTemp.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            s.charging = st.isCharging
            s.powered = st.isPowered
            s.locked = st.lockedState
            s.lat = Double(st.lat.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            s.lng = Double(st.lng.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            Store.shared.appendStatusSample(s)
        }
    }

    /// 2.60：跨天收尾 —— 把「上一统计日最后一次读数 → 本帧读数」之间的总里程差补记到上一日归档。
    /// 只在「上一统计日正好是昨天」且「上一帧采集时间也在昨天」时补记：
    /// 隔了多天不知道是哪天跑的，不补；锚点不是昨天的帧，说明中间有更早的断档，也不补。
    /// 里程差 0 < gap ≤ 100 km 才采信；若电量也同步干净地降了（未充电、0 < 降幅 ≤ 20 度），
    /// 把这一段耗电按行驶耗电一起补进去，保证昨天归档的「里程 / 耗电 / 百公里」自洽。
    /// 同时把昨天的总里程快照更新为本帧读数，让历史轨迹页的相邻快照差也对齐。
    private func closePreviousEnergyDay(prevDay: String, prevMile: String, prevKwh: String,
                                        prevTs: String, curMile: String, curKwh: String,
                                        charging: Bool) {
        guard !prevDay.isEmpty else { return }
        let store = Store.shared
        let yDate = Calendar.current.date(byAdding: .day, value: -1, to: Date()) ?? Date()
        guard prevDay == Diary.ymd(yDate) else { return }
        // 上一帧必须是昨天采到的（否则中间断了好几天，差值不能算在昨天头上）
        if let ts = Int64(prevTs), ts > 0,
           Diary.ymd(Date(timeIntervalSince1970: TimeInterval(ts))) != prevDay { return }
        guard let pm = Double(prevMile.trimmingCharacters(in: .whitespacesAndNewlines)),
              let cm = Double(curMile.trimmingCharacters(in: .whitespacesAndNewlines)),
              cm > pm, cm - pm <= 100 else { return }
        let gap = cm - pm
        // 1) 昨天最后一次读数可能是出发前的旧值 —— 把昨天的总里程快照更新为本帧读数
        store.upsertMileageSnapshot(MileageSnapshot(day: prevDay, odo: cm))
        // 2) 昨天归档：补里程 + 可确定的耗电
        var history = store.loadEnergyHistory()
        guard let idx = history.firstIndex(where: { $0.day == prevDay }) else {
            energyHistory = store.loadEnergyHistory()
            return
        }
        var rec = history[idx]
        rec.km += gap
        if !charging,
           let pk = Double(prevKwh.trimmingCharacters(in: .whitespacesAndNewlines)),
           let ck = Double(curKwh.trimmingCharacters(in: .whitespacesAndNewlines)),
           pk > ck, pk - ck <= 20 {
            let dk = pk - ck
            // 有拆分数据：这段里程是车在动时跑出来的 → 记行驶耗电；老数据只有总耗电 → 只补总耗电
            if rec.driveKwh > 0 || rec.idleKwh > 0 || rec.parkKwh > 0 { rec.driveKwh += dk }
            rec.usedKwh += dk
        }
        history[idx] = rec
        store.saveEnergyHistory(history)
        energyHistory = store.loadEnergyHistory()
    }

    /// 2.58：怠速耗电（度）—— 车没动且没充电的这一帧，耗了多少电。
    /// 优先走「瞬时接口」积分：功率(kW) = 电压(V) × |电流(A)| ÷ 1000，
    /// 再 × 本帧与上一帧的采集时间间隔(秒) ÷ 3600 得度数。
    /// 只在「采集时间连续推进（2~120 秒）、电压 ≥ 100V、|电流| ≥ 0.5A」时采信 ——
    /// 比剩余电量 0.1 度一档的降幅精细得多，短时间怠速开空调也能立刻累积出来。
    /// 间隔太长（App 退后台 / 轮询断档）或读数缺失时，退回本帧剩余电量降幅 `deltaKwh` 兜底。
    /// 单帧积分护栏 0~2 度（120 秒内正常怠速不可能超过 2 度），超出视为异常读数。
    private func idleEnergyThisFrame(_ st: LLBStatus, deltaKwh: Double, nowTS: Int64) -> Double {
        let prevTS = Int64(Store.shared.llbEcoLastTs) ?? 0
        guard prevTS > 0, nowTS > prevTS else { return deltaKwh }
        let dt = nowTS - prevTS
        guard dt >= 2 && dt <= 120 else { return deltaKwh }
        let v = Double(st.voltage.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let i = Double(st.current.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        guard v >= 100, abs(i) >= 0.5 else { return deltaKwh }
        let kwh = v * abs(i) / 1000.0 * Double(dt) / 3600.0
        guard kwh > 0 && kwh <= 2.0 else { return deltaKwh }
        return kwh
    }

    /// 2.53：跨天归零 —— 打开能耗页时主动调用，避免「今天」还挂着昨天的残留累计。
    /// 只要「上次统计日期」不是今天，就把今日累计字段归零，从当天重新累计。
    /// 纯本地幂等操作，刷新车况（handleEnergy / handleCharging）里也会各自做一次，
    /// 这里多调一次只是让「打开能耗页」这个动作本身也触发归零。
    func rolloverIfNeeded() {
        let store = Store.shared
        let day = Diary.ymd(Date())
        var changed = false
        if store.llbEcoDay != day {
            store.llbEcoDay = day
            store.llbEcoKm = "0"
            store.llbEcoKwh = "0"
            store.llbEcoDriveKwh = "0"
            store.llbEcoIdleKwh = "0"
            store.llbEcoParkKwh = "0"
            // 2.60：今天起点里程还没立 —— 清空它（并保留上一帧的锚点/时间戳），
            // 等下一帧 handleEnergy 先给昨天收尾、再立今天起点。
            store.llbEcoStartMile = ""
            changed = true
        }
        if store.energyChargeDay != day {
            store.energyChargeDay = day
            store.energyChargeDayKwh = "0"
            store.energyChargeDayCost = "0"
            changed = true
        }
        if changed {
            // 归零后立即归档一条「今天」的空记录，覆盖昨天误归档的残留值，
            // 让能耗页「今日」立刻显示 — 而不是昨天的数字。
            archiveTodayEnergy()
        }
    }

    /// 2.56：导出「能耗相关全部内容」为 CSV 文本，供用户分享 / 导入表格 / 交给 AI 分析。
    /// 分四段：每日能耗汇总、充电记录逐条、车辆状态快照（小时级采样）、总里程快照。
    /// 返回 nil 表示四段都没有数据。
    func exportEnergyCSV() -> String? {
        let store = Store.shared
        let energy = store.loadEnergyHistory()
        let records = store.loadChargeRecords()
        let samples = store.loadEnergySamples()
        let snaps = store.loadMileageSnapshots()
        guard !energy.isEmpty || !records.isEmpty || !samples.isEmpty || !snaps.isEmpty else { return nil }
        var out: [String] = []
        out.append("五菱控车 能耗与充电数据全量导出")
        out.append("导出时间," + Diary.fileStamp())
        out.append("")

        // 一、每日能耗汇总
        out.append("【每日能耗汇总】")
        out.append("日期,行驶里程(km),耗电(度),充电度数(度),充电费用(元),百公里电耗(度),行驶耗电(度),怠速耗电(度),驻车耗电(度)")
        for e in energy {
            let per = e.per100km.map { String(format: "%.2f", $0) } ?? ""
            out.append(String(format: "%@,%.1f,%.2f,%.2f,%.2f,%@,%.2f,%.2f,%.2f",
                              e.day, e.km, e.usedKwh, e.chargedKwh, e.chargedCost, per, e.driveKwh, e.idleKwh, e.parkKwh))
        }
        out.append("")

        // 二、充电记录逐条
        out.append("【充电记录逐条】")
        out.append("开始时间,结束时间,开始电量(度),结束电量(度),充入度数(度),费用(元),费用来源,纬度,经度,位置,方式")
        for r in records {
            let start = Diary.stamp(r.startAt)
            let end = r.endAt > 0 ? Diary.stamp(r.endAt) : "充电中"
            let type = r.chargeType == 1 ? "快充" : "慢充"
            // 2.65：标记费用是「手动确认」还是「自动估价」，只有手动的才参与平均电价
            let src = r.costConfirmed ? "手动" : "自动"
            out.append(String(format: "%@,%@,%.2f,%.2f,%.2f,%.2f,%@,%.6f,%.6f,%@,%@",
                              start, end, r.startKwh, r.endKwh, r.gainedKwh, r.cost, src, r.lat, r.lng, r.place, type))
        }
        out.append("")

        // 三、车辆状态快照（小时级采样，10 分钟节流一条）
        out.append("【车辆状态快照】")
        out.append("时间,剩余电量(度),总里程(km),电压(V),电流(A),SOC(%),续航(km),电池温(℃),电机温(℃),充电中,上电,锁车,纬度,经度")
        for s in samples {
            let chg = s.charging ? "1" : "0"
            let pwd = s.powered ? "1" : "0"
            let lock: String
            if let l = s.locked { lock = l ? "1" : "0" } else { lock = "" }
            out.append(String(format: "%@,%.2f,%.1f,%.1f,%.1f,%.0f,%.0f,%.0f,%.0f,%@,%@,%@,%.6f,%.6f",
                              Diary.stampSec(s.ts), s.kwh, s.odo, s.voltage, s.current, s.soc,
                              s.range, s.batteryTemp, s.motorTemp, chg, pwd, lock, s.lat, s.lng))
        }
        out.append("")

        // 四、总里程快照（B 账号每日最后读数）
        out.append("【总里程快照】")
        out.append("日期,总里程(km)")
        for m in snaps {
            out.append(String(format: "%@,%.1f", m.day, m.odo))
        }

        return out.joined(separator: "\n")
    }

    /// 2.33/2.34：把「今天」的能耗结果写进历史（按日期去重，永久保留）。
    /// 里程/耗电取当日累计的 ecoKm / ecoKwh，充电度数取 energyChargeDayKwh，
    /// 充电费用取 energyChargeDayCost（手动填写累加）。
    private func archiveTodayEnergy() {
        let store = Store.shared
        let day = Diary.ymd(Date())
        let km = Double(store.llbEcoKm) ?? 0
        let used = Double(store.llbEcoKwh) ?? 0
        let drive = Double(store.llbEcoDriveKwh) ?? 0
        let idle = Double(store.llbEcoIdleKwh) ?? 0
        let park = Double(store.llbEcoParkKwh) ?? 0
        let charged = Double(store.energyChargeDayKwh) ?? 0
        let cost = Double(store.energyChargeDayCost) ?? 0
        let rec = EnergyDay(day: day, km: km, usedKwh: used, chargedKwh: charged, chargedCost: cost,
                            driveKwh: drive, idleKwh: idle, parkKwh: park)
        store.upsertEnergyDay(rec)
        energyHistory = store.loadEnergyHistory()
    }

    /// 1.93：车速估算 —— 接口没有车速字段，用相邻两帧车机 GPS 位移 ÷ 采集时间差。
    /// 重复帧（collectTime 相同）不动锚点；>90 秒断档也只重置锚点，不硬算。
    private func handleSpeed(_ st: LLBStatus) {
        guard let lat = Double(st.lat.trimmingCharacters(in: .whitespacesAndNewlines)),
              let lng = Double(st.lng.trimmingCharacters(in: .whitespacesAndNewlines)),
              lat != 0, lng != 0,
              let t = LLBStore.parseCollect(st.collectTime) else { return }
        guard let la = lastLat, let lo = lastLng, let lt = lastLocT else {
            lastLat = lat; lastLng = lng; lastLocT = t
            return
        }
        let dt = t.timeIntervalSince(lt)
        if abs(dt) < 2 { return }
        if dt > 90 {
            lastLat = lat; lastLng = lng; lastLocT = t
            estSpeedKph = 0
            return
        }
        if dt < 0 { return }
        let d = LLBStore.haversine(la, lo, lat, lng)
        if d >= 0 && d <= 4000 {
            let v = d / dt * 3.6
            estSpeedKph = v < 3 ? 0 : Int(v.rounded())
        }
        lastLat = lat; lastLng = lng; lastLocT = t
    }

    // 2.01：小组件已删除。原来的 `pushWidget(_:)`（把车况写进 App Group 供
    // 「车辆信息」桌面小组件显示）与 `lastWidgetWriteOK` 诊断位一起拿掉了。
    // 顺带解决了一个老问题：它每 15 秒要调 4 次 `WidgetCenter.reloadAllTimelines()`
    // （refresh 里一次 + commit 里一次，每次又 reload 两遍），早就把 WidgetKit
    // 的每日刷新预算刷爆了 —— 表现就是小组件长期停在旧数据上，而 App 里毫无提示。

    /// 只重读预约设置（保存 / 取消之后调）
    func refreshReserve() {
        guard configured else { return }
        let v = vin
        guard !v.isEmpty else { return }
        LLBAPI.fetchReserve(token: token, vin: v) { [weak self] res in
            guard let self = self else { return }
            switch res {
            case .success(let rv):
                self.reserve = rv
            case .failure(let err):
                if LLBAPI.isSessionExpired(err) {
                    self.reloginThen(retry: { [weak self] in self?.refreshReserve() })
                }
            }
        }
    }

    /// 保存预约时段；`done(true)` 表示接口已受理（并已开始刷新预约状态）
    func saveReserve(startHour: Int, startMinute: Int, endHour: Int, endMinute: Int,
                     done: @escaping (Bool) -> Void) {
        guard configured, !reserveBusy else { done(false); return }
        let v = vin
        guard !v.isEmpty else {
            note = "✗ 还没拿到 VIN，先刷新一次车辆信息"
            done(false)
            return
        }
        reserveBusy = true
        LLBAPI.saveReserve(token: token, vin: v,
                           startHour: startHour, startMinute: startMinute,
                           endHour: endHour, endMinute: endMinute) { [weak self] res in
            guard let self = self else { return }
            self.reserveBusy = false
            switch res {
            case .success:
                self.note = "✓ 预约充电已保存"
                self.refreshReserve()
                done(true)
            case .failure(let err):
                if LLBAPI.isSessionExpired(err) {
                    self.reloginThen(retry: { [weak self] in
                        self?.saveReserve(startHour: startHour, startMinute: startMinute,
                                          endHour: endHour, endMinute: endMinute, done: done)
                    }, fail: { done(false) })
                } else {
                    self.note = "✗ 预约充电失败：" + err.localizedDescription
                    done(false)
                }
            }
        }
    }

    /// 取消预约
    func cancelReserve(done: @escaping (Bool) -> Void) {
        guard configured, !reserveBusy else { done(false); return }
        let v = vin
        guard !v.isEmpty else {
            note = "✗ 还没拿到 VIN，先刷新一次车辆信息"
            done(false)
            return
        }
        reserveBusy = true
        LLBAPI.cancelReserve(token: token, vin: v) { [weak self] res in
            guard let self = self else { return }
            self.reserveBusy = false
            switch res {
            case .success:
                self.note = "✓ 已取消预约充电"
                self.refreshReserve()
                done(true)
            case .failure(let err):
                if LLBAPI.isSessionExpired(err) {
                    self.reloginThen(retry: { [weak self] in self?.cancelReserve(done: done) },
                                     fail: { done(false) })
                } else {
                    self.note = "✗ 取消预约失败：" + err.localizedDescription
                    done(false)
                }
            }
        }
    }
}


// ==========================================================================
//  SXKC/Ble/BleCentral.swift  ——  蓝牙中心（状态帧回调在这里）
// ==========================================================================

protocol BleCentralDelegate: AnyObject {
    func bleLog(_ b: BleCentral, _ s: String)
    func bleLink(_ b: BleCentral, _ s: String)
    func bleRssi(_ b: BleCentral, _ rssi: Int)
    func bleArmed(_ b: BleCentral, _ armed: Bool)
    /// 状态帧原始 16 字节。门位（body[3]）从这里取
    func bleStatusBody(_ b: BleCentral, _ body: [UInt8])
    func bleDone(_ b: BleCentral, ok: Bool, msg: String)
    func bleConnected(_ b: BleCentral, _ connected: Bool)
    /// 1.68：连接 10 秒超时（没连上就放弃）。AutoEngine 用来做连续超时退避
    func bleConnectTimedOut(_ b: BleCentral)
    /// 诊断页：扫描到设备
    func bleDiscovered(_ b: BleCentral, _ p: CBPeripheral, rssi: Int, adv: [String: Any])
    /// 诊断页：服务枚举完成
    func bleServices(_ b: BleCentral, _ services: [CBService])
}

extension BleCentralDelegate {
    func bleLog(_ b: BleCentral, _ s: String) {}
    func bleLink(_ b: BleCentral, _ s: String) {}
    func bleRssi(_ b: BleCentral, _ rssi: Int) {}
    func bleArmed(_ b: BleCentral, _ armed: Bool) {}
    func bleStatusBody(_ b: BleCentral, _ body: [UInt8]) {}
    func bleDone(_ b: BleCentral, ok: Bool, msg: String) {}
    func bleConnected(_ b: BleCentral, _ connected: Bool) {}
    func bleConnectTimedOut(_ b: BleCentral) {}
    func bleDiscovered(_ b: BleCentral, _ p: CBPeripheral, rssi: Int, adv: [String: Any]) {}
    func bleServices(_ b: BleCentral, _ services: [CBService]) {}
}

/// 蓝牙通道（iOS 重写版）。
///
/// ## 与 Android 版最本质的差别
///
/// Android 能拿到车机 MAC `99:99:16:20:C3:0D` 并按地址直连；**iOS 不允许**。
/// CoreBluetooth 从系统层面屏蔽了 MAC，扫描只返回 `CBPeripheral.identifier`
/// ——一个在本机生成、会随系统重装/抹机变化的 UUID。
///
/// 所以定位方式改成两级：
/// 1. 首次：扫描 → 连上 → 校验 0xFFE0/0xFFE1 指纹 → 把 identifier 存进 UserDefaults；
/// 2. 以后：`retrievePeripherals(withIdentifiers:)` 直接取回对象并 `connect()`。
///
/// 第 2 步不依赖广播包内容，所以即使车机广播里不带 0xFFE0 也能连
/// ——这也正是 Android 那套「记住地址」思路在 iOS 上唯一等价的做法。
///
/// 一次动作的时序（实测）：连接 0.5s → 发现服务 0.4s → 订阅 0.05s →
/// 握手 0.1s → 回执 0.1s。已连状态下开锁只剩「握手 + 指令」约 0.2s。
final class BleCentral: NSObject {

    static let svcCar = CBUUID(string: "FFE0")
    static let chrCar = CBUUID(string: "FFE1")
    static let svcBattery = CBUUID(string: "180F")
    static let chrBattery = CBUUID(string: "2A19")
    private static let restoreId = "cn.sxkc.ios.central"

    private static let CONNECT_TIMEOUT_MS: Int = 10000
    /// 两次发起连接之间的最小间隔。太密没用：刚断的链路在车机侧还没释放，
    /// 连上去只会再超时一次，日志里就是「12s 后重连」却 3 秒就重连、随后又超时的死循环。
    private static let RETRY_GAP_MS: Int64 = 4000

    // MARK: 状态

    weak var delegate: BleCentralDelegate?

    private(set) var central: CBCentralManager!
    private(set) var peripheral: CBPeripheral?
    private var chr: CBCharacteristic?
    private var batteryChr: CBCharacteristic?

    private(set) var ready = false
    private(set) var busy = false
    private(set) var connected = false
    private(set) var rssi = -127
    private(set) var battery = -1

    private var btkey: [UInt8]?
    private var busKey: [UInt8]?
    private var tid = ""
    private var seq = 1

    private var keepAlive = false
    private var wantUnlock = false
    private var done = false
    private var hsTries = 0
    private var lastRssiAt: Int64 = 0
    private var lastAttemptAt: Int64 = 0
    private var lastSeen: Int64 = 0
    private var lastLoggedMissing = ""

    /// 每次动作递增，用于让旧定时器失效
    private var gen = 0

    private var scanning = false
    /// 这一轮扫的是不是「按服务过滤」。重复调用同一种扫描直接忽略，
    /// 否则每调一次就 stopScan + 重扫，把兜底定时器叠成两份（实测同一秒两条「扫描车机」）。
    private var scanningFiltered = false
    /// 扫描代号：每起一轮 +1，上一轮挂着的 6 秒 / 20 秒兜底定时器看它自动失效
    private var scanGen = 0
    /// 正在发起连接。iOS 的 connect() 没有同步返回值，只能自己记一笔，
    /// 否则连点「手动连接」会叠出 4 次 connect + 4 次握手，最后特征引用全乱。
    private var connecting = false
    /// 保活心跳：车机侧 10 秒内没有往来就断链路（实测 12 秒），
    /// 只靠被动收状态帧不够稳，主动 readRSSI 既保活又顺手更新距离。
    private var pingTimer: Timer?
    /// 快速采样档（1.28）：等开锁的窗口里用 2 秒，其余 5 秒。
    private var pingFast = false
    private var lastStatusFlags = ""
    /// 上一次的门位字节，用来判断门开关是否变化（日志只在变化时记一行）
    private var lastDoorByte: UInt8 = 0xFF

    private var sawAnyDevice = false
    private(set) var diagMode = false

    /// 用户手动清空的日志位置（诊断页）
    var connectHint = ""

    // MARK: 生命周期

    override init() {
        super.init()
        central = CBCentralManager(delegate: self,
                                   queue: .main,
                                   options: [CBCentralManagerOptionRestoreIdentifierKey: BleCentral.restoreId])
    }

    func configure(tid: String, btkeyHex: String) {
        self.tid = tid
        if !btkeyHex.isEmpty {
            let k = Hex.to(btkeyHex)
            if k.count == 16 { btkey = k }
        }
        if let s = savedUuid, let p = central?.retrievePeripherals(withIdentifiers: [s]).first {
            if peripheral == nil {
                peripheral = p
                p.delegate = self
            }
        }
    }

    func setKeepAlive(_ on: Bool) {
        keepAlive = on
        if on { startPing() } else { stopPing() }
    }

    // MARK: 保活

    /// 心跳。车机侧一旦 10 秒左右收不到任何往来就把链路掐掉
    /// （日志里两次典型现场：连上 12 秒后 `The connection has timed out unexpectedly`），
    /// 而它自己的状态帧是「有变化才推」，空闲十几秒很正常 —— 光靠被动收包必断。
    ///
    /// 用 readRSSI 而不是发业务帧：不改车机状态、不需要密钥、还能顺手刷新距离。
    private func startPing() {
        guard keepAlive, ready else { return }
        stopPing()
        // 采样提速（1.28）：等开锁的窗口里 2 秒读一次，其余时间仍然是 5 秒。
        //
        // 5 秒是保活底线（车机 10 秒没往来就掐链路），不是判定需要的精度。
        // 而判定要的是「人刚走到车边」那一下 —— 2 秒一读能把发现时间从
        // 5~10 秒压到 2~4 秒；配合未平滑值，开锁提前十几秒。
        // 只在「车锁着 + 蓝牙连着」时提速，开车走了或人走远了自动回 5 秒。
        let iv = pingFast ? 2.0 : 5.0
        let t = Timer(timeInterval: iv, repeats: true) { [weak self] _ in
            guard let self = self else { return }
            guard self.connected, let p = self.peripheral, p.state == .connected else { return }
            p.readRSSI()
        }
        RunLoop.main.add(t, forMode: .common)
        pingTimer = t
    }

    /// 快速采样开关。档位没变就不重启定时器 —— 这个方法每次判定都会调。
    func setFastRssi(_ on: Bool) {
        guard keepAlive, ready, pingFast != on else {
            pingFast = on
            return
        }
        pingFast = on
        startPing()
        log("· RSSI 采样切换：\(on ? "2 秒（等开锁）" : "5 秒（保活）")")
    }

    private func stopPing() {
        pingTimer?.invalidate()
        pingTimer = nil
    }

    var hasSavedTarget: Bool {
        return savedUuid != nil
    }

    var savedName: String {
        return Store.shared.str(StoreKey.peripheralName)
    }

    private var savedUuid: UUID? {
        let s = Store.shared.str(StoreKey.peripheralId)
        return UUID(uuidString: s)
    }

    var lastSeenMs: Int64 { return lastSeen }
    var isConnected: Bool { return connected }
    var isReady: Bool { return ready && peripheral != nil }
    var chargerCharacteristic: CBCharacteristic? { return batteryChr }
    var batteryLevel: Int { return battery }

    // MARK: - 连接

    /// 需要时连上去；已连或正在连则什么都不做
    func ensureConnected() {
        guard central.state == .poweredOn else {
            logOnce("no-bt", "蓝牙未开启或未授权蓝牙权限")
            return
        }
        if connecting { return }
        if let p = peripheral {
            if p.state == .connected { return }
            if p.state == .connecting { return }
            if CarAPI.nowMs() - lastAttemptAt < BleCentral.RETRY_GAP_MS { return }
            connectHint = p.name ?? p.identifier.uuidString
            log("重连车机 \(connectHint)")
            beginConnect(p)
            return
        }
        if let u = savedUuid,
           let p = central.retrievePeripherals(withIdentifiers: [u]).first {
            // 这一支原来没有节流：只要 peripheral 被清成 nil（比如连接超时后会清），
            // 任何一个 ensureConnected 调用者都能在断开 3 秒后立刻重连，退避形同虚设，
            // 而刚断的链路往往还没恢复，重连必然再超时一次。这里跟上面用同一个间隔。
            if CarAPI.nowMs() - lastAttemptAt < BleCentral.RETRY_GAP_MS { return }
            peripheral = p
            p.delegate = self
            connectHint = p.name ?? u.uuidString
            log("连接已记住的车机 \(p.name ?? u.uuidString)")
            beginConnect(p)
            return
        }
        // 没有任何记录 → 只能扫一遍把车机找出来
        startScan(filtered: true)
    }

    /// 统一入口：记一笔「正在连」+ 起连接超时定时器
    private func beginConnect(_ p: CBPeripheral) {
        connecting = true
        lastAttemptAt = CarAPI.nowMs()
        central.connect(p, options: nil)
        scheduleConnectTimeout()
    }

    func disconnect() {
        gen += 1          // 让所有挂起的超时回调失效
        scanning = false
        scanGen += 1
        connecting = false
        stopPing()
        central.stopScan()
        if let p = peripheral {
            central.cancelPeripheralConnection(p)
        }
        peripheral = nil
        chr = nil
        ready = false
        connected = false
        busKey = nil
        rssi = -127
        log("断开蓝牙")
    }

    /// 退出登录时的清场：断链 + 清掉内存里的会话密钥。
    ///
    /// 与 `disconnect()` 的区别是这里还会清 tid / btkey / 序号，防止换账号后
    /// 残留上一账号的解密密钥；但**不动** Store 里的 `peripheralId` ——
    /// 车机平时不广播，identifier 一删可能就再也找不回来了（iOS 没有 MAC 可兜底）。
    func releaseSession() {
        gen += 1
        keepAlive = false
        scanning = false
        scanGen += 1
        connecting = false
        stopPing()
        diagMode = false
        central?.stopScan()
        if let p = peripheral {
            central?.cancelPeripheralConnection(p)
        }
        peripheral = nil
        chr = nil
        batteryChr = nil
        ready = false
        connected = false
        busy = false
        done = false
        wantUnlock = false
        hsTries = 0
        tid = ""
        btkey = nil
        busKey = nil
        seq = 1
        rssi = -127
        battery = -1
        lastSeen = 0
        lastRssiAt = 0
        lastAttemptAt = 0
        lastStatusFlags = ""
        lastDoorByte = 0xFF
        lastLoggedMissing = ""
        log("已清空蓝牙会话（车机记录保留）")
    }

    private func scheduleConnectTimeout() {
        let g = gen
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(BleCentral.CONNECT_TIMEOUT_MS)) { [weak self] in
            guard let self = self, self.gen == g else { return }
            if !self.ready && self.peripheral != nil && !self.connected {
                self.log("连接超时，放弃本次")
                self.delegate?.bleConnectTimedOut(self)
                if self.busy && !self.done {
                    self.fail("连不上车机 \(self.connectHint)")
                }
                self.disconnect()
            }
        }
    }

    // MARK: - 扫描

    func startScan(filtered: Bool) {
        guard central.state == .poweredOn else { return }
        // 同一种扫描已经在跑就直接忽略。原来每调一次都 stopScan + 重扫，
        // 6 秒和 20 秒两个兜底定时器会叠成两份 —— 日志里同一秒两条「扫描车机」、
        // 六秒后两条「退化为全量扫描」就是这么来的。
        if scanning && scanningFiltered == filtered { return }
        if scanning { central.stopScan() }   // 过滤 → 全量 是正当降级，允许切换

        scanGen += 1
        let g = scanGen
        scanning = true
        scanningFiltered = filtered
        sawAnyDevice = false
        let services: [CBUUID]? = filtered ? [BleCentral.svcCar] : nil
        log(filtered ? "扫描车机（按 0xFFE0 服务过滤）…" : "全量扫描（不过滤）…")
        central.scanForPeripherals(withServices: services,
                                   options: [CBCentralManagerScanOptionAllowDuplicatesKey: true])

        // 过滤扫不到就退化为全量扫；全量也找不到就提示去诊断页
        if filtered {
            DispatchQueue.main.asyncAfter(deadline: .now() + 6.0) { [weak self] in
                guard let self = self, self.scanGen == g, self.scanning,
                      self.peripheral == nil, !self.sawAnyDevice else { return }
                self.log("广播里没有 0xFFE0，退化为全量扫描")
                self.startScan(filtered: false)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 20.0) { [weak self] in
            guard let self = self, self.scanGen == g, !self.diagMode,
                  self.scanning, self.peripheral == nil else { return }
            self.scanning = false
            self.central.stopScan()
            self.log("扫不到车机。请到「蓝牙诊断」页全量扫描，手动连接一次，之后会自动记住")
        }
    }

    func startDiagScan() {
        diagMode = true
        startScan(filtered: false)
    }

    /// 从诊断页配对完之后 diagMode 会一直留着，而 diagMode 开着时
    /// 自动扫描不会超时、不会提示「扫不到车机」。自动模式启动时清掉它。
    func clearDiagMode() {
        diagMode = false
    }

    func stopDiagScan() {
        scanning = false
        scanGen += 1
        central.stopScan()
        diagMode = false
        log("停止扫描")
    }

    /// 诊断页手动指定设备
    func connectManually(_ p: CBPeripheral) {
        // 同一个设备已经在连 / 已连上：直接回一行日志，别再发一次 connect。
        // 连点四下就是四次握手、四个会话，特征引用最后会指向一个已经废弃的 session，
        // 之后所有写入都报「没有连接或没有可写特征」。
        if p.state == .connecting || connecting {
            log("正在连接 \(p.name ?? "这台设备")，不用重复点")
            return
        }
        if p.state == .connected && peripheral?.identifier == p.identifier {
            log("已经连着 \(p.name ?? "这台设备")")
            return
        }
        diagMode = true
        scanning = false
        scanGen += 1
        central.stopScan()
        if let old = peripheral, old.identifier != p.identifier {
            central.cancelPeripheralConnection(old)
        }
        peripheral = p
        p.delegate = self
        ready = false
        connected = false
        connectHint = p.name ?? p.identifier.uuidString
        log("手动连接 \(p.name ?? "未命名") / \(p.identifier.uuidString)")
        beginConnect(p)
    }

    // MARK: - 动作

    /// 执行一次开锁 / 锁车；结果通过 delegate 回传
    func perform(unlock: Bool) {
        if busy {
            finish(false, "上一条指令还在执行")
            return
        }
        guard let k = btkey, k.count == 16 else {
            finish(false, "还没有 btkey，请先登录成功一次")
            return
        }
        gen += 1
        busy = true
        done = false
        wantUnlock = unlock
        hsTries = 0

        if ready && chr != nil && busKey != nil {
            // 已连好且握过手：0.2 秒就能发出去
            sendAction()
            return
        }
        if connected && chr != nil && btkey != nil {
            // 链路还在，只是握手没成（上一次握手应答丢了 / 刚被车机踢过）：
            // 补一次握手比重新连接快得多，也不用再走 13 秒的连接超时。
            log("链路还在但没有会话密钥，重新握手")
            handshake()
            let g0 = gen
            DispatchQueue.main.asyncAfter(deadline: .now() + 6.0) { [weak self] in
                guard let self = self, self.gen == g0 else { return }
                if self.busy && !self.done && !self.ready { self.fail("握手无应答") }
            }
            return
        }
        ensureConnected()
        let g = gen
        DispatchQueue.main.asyncAfter(deadline: .now() + 13.0) { [weak self] in
            guard let self = self, self.gen == g else { return }
            if self.busy && !self.done && !self.ready {
                self.fail("连不上车机，请靠近车辆再试")
            }
        }
    }

    /// 读一次 RSSI（距离判定的唯一来源；内部 800ms 节流）
    func readRssi(force: Bool = false) {
        guard let p = peripheral, p.state == .connected else { return }
        let now = CarAPI.nowMs()
        if !force && now - lastRssiAt < 800 { return }
        lastRssiAt = now
        p.readRSSI()
    }

    /// 诊断页用：直接发一段 HEX（不加密、不加帧头）
    func sendRawHex(_ s: String) {
        let bytes = Hex.to(s)
        // 两种情况分开报：原来一句「没有连接或没有可写特征」把「输入框是空的」也算进去了，
        // 日志里连续四条一样的报错会让人以为是蓝牙掉了。
        if bytes.isEmpty {
            log("✗ 输入框里没有有效 HEX")
            return
        }
        guard let p = peripheral, let c = chr else {
            log("✗ 没有连接或没有可写特征")
            return
        }
        log("直发 \(Hex.of(bytes))")
        p.writeValue(Data(bytes), for: c, type: .withResponse)
    }

    /// 诊断页用：自动派生 btrand 后发控制帧
    func sendControlFrame(unlock: Bool) {
        guard let k = btkey, k.count == 16 else {
            log("✗ 没有 btkey")
            return
        }
        let rk = Frame.btrandKey(CarAPI.nowMs())
        busKey = Hex.to(rk + "FFFF")
        let payload: [UInt8] = unlock ? [0x01] : [0x00, 0x01]
        guard let f = try? Frame.build(type: Frame.TYPE_CTRL, seq: nextSeq(),
                                       payload: payload, key: busKey!, handshake: false) else {
            log("✗ 组帧失败")
            return
        }
        write(f)
        log((unlock ? "开锁帧 " : "锁车帧 ") + Hex.of(f))
    }

    // MARK: - 握手 / 指令

    private func nextSeq() -> Int {
        seq += 1
        if seq > 0xFFFF { seq = 1 }
        return seq
    }

    private func handshake() {
        guard !ready, let c = chr, let p = peripheral, let k = btkey else { return }
        hsTries += 1
        let rk = Frame.btrandKey(CarAPI.nowMs())
        busKey = Hex.to(rk + "FFFF")
        guard let f = try? Frame.build(type: Frame.TYPE_HANDSHAKE, seq: nextSeq(),
                                       payload: Hex.to(rk), key: k, handshake: true) else {
            fail("握手组帧失败")
            return
        }
        log("握手 #\(hsTries) key=\(rk)")
        p.writeValue(Data(f), for: c, type: .withResponse)

        let g = gen
        if hsTries < 3 {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) { [weak self] in
                guard let self = self, self.gen == g, !self.ready, self.peripheral != nil else { return }
                self.handshake()
            }
        } else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
                guard let self = self, self.gen == g else { return }
                if !self.ready && self.busy && !self.done { self.fail("握手无应答") }
            }
        }
    }

    private func sendAction() {
        guard let k = busKey, let c = chr, let p = peripheral else {
            fail("业务密钥缺失")
            return
        }
        let payload: [UInt8] = wantUnlock ? [0x01] : [0x00, 0x01]
        guard let f = try? Frame.build(type: Frame.TYPE_CTRL, seq: nextSeq(),
                                       payload: payload, key: k, handshake: false) else {
            fail("指令组帧失败")
            return
        }
        p.writeValue(Data(f), for: c, type: .withResponse)
        log((wantUnlock ? "开锁 " : "锁车 ") + Hex.of(f))

        let g = gen
        DispatchQueue.main.asyncAfter(deadline: .now() + 5.0) { [weak self] in
            guard let self = self, self.gen == g else { return }
            if self.busy && !self.done { self.fail("车机未回执") }
        }
    }

    private func write(_ f: [UInt8]) {
        guard let p = peripheral, let c = chr else { return }
        p.writeValue(Data(f), for: c, type: .withResponse)
    }

    // MARK: - 收包

    private func onFrame(_ v: [UInt8]) {
        guard v.count >= 20 else { return }
        lastSeen = CarAPI.nowMs()

        // 接收方向一律先试 btrand（握手应答 / 状态帧 / 回执都是它加密的），再退回 btkey。
        // open() 内部会校验帧头与 CRC，用错密钥必然返回 nil。
        var body: [UInt8]?
        if let k = busKey { body = Frame.open(v, k) }
        if body == nil, let k = btkey { body = Frame.open(v, k) }
        guard let b = body, b.count >= 3 else { return }

        let type = Int(b[0])
        let st = Int(b[2])

        if type == Frame.TYPE_HANDSHAKE {
            if st == 0x00 {
                ready = true
                log("握手成功")
                link("蓝牙就绪")
                startPing()
                if busy && !done { sendAction() }
            } else {
                log("握手被拒 code=\(st)")
                if hsTries >= 2 { fail("握手被拒 code=\(st)") }
            }
        } else if type == Frame.TYPE_STATUS {
            let armed = Frame.armedOfStatusBody(b)
            // 状态帧只在 flags 或门位变化时记一行，且把整帧明文带上 ——
            // 之前只记 armed 的布尔值，01/11/21 之间的来回跳完全看不出来。
            let fl = Frame.statusFlags(b)
            let doorByte: UInt8 = b.count > 3 ? b[3] : 0
            if lastStatusFlags != fl || lastDoorByte != doorByte {
                lastStatusFlags = fl
                lastDoorByte = doorByte
                let doorTxt = Frame.anyDoorOpen(b) ? "有门开着" : "四门全关"
                log("状态帧 flags=\(fl) \(armed ? "已锁" : "未锁") 门位=\(doorTxt) body=\(Hex.of(b))")
            }
            delegate?.bleArmed(self, armed)
            delegate?.bleStatusBody(self, b)
            if busy && !done && armed == !wantUnlock {
                succeed(wantUnlock ? "已解锁" : "已锁车")
            }
        } else if type == Frame.TYPE_CTRL {
            // 没有正在执行的指令时（比如诊断页直接发的帧）只记一行，
            // 不能走 succeed()：它会把 done 置 true，下一条真指令的回执就吞了。
            if busy && !done {
                if st == 0x00 { succeed("车机已执行") } else { fail("车机返回 \(st)") }
            } else {
                log(st == 0x00 ? "← 车机执行回执" : "← 车机返回 \(st)")
            }
        }
    }

    // MARK: - 收尾

    private func succeed(_ msg: String) { finish(true, msg) }
    private func fail(_ msg: String) { finish(false, msg) }

    private func finish(_ ok: Bool, _ msg: String) {
        if done { return }
        done = true
        busy = false
        lastSeen = CarAPI.nowMs()
        log((ok ? "✓ " : "✗ ") + msg)
        delegate?.bleDone(self, ok: ok, msg: msg)
        if !keepAlive {
            let g = gen
            DispatchQueue.main.asyncAfter(deadline: .now() + 8.0) { [weak self] in
                guard let self = self, self.gen == g, !self.busy, !self.keepAlive else { return }
                self.disconnect()
            }
        }
    }

    // MARK: - 工具

    private func log(_ s: String) {
        delegate?.bleLog(self, s)
    }

    private func link(_ s: String) {
        delegate?.bleLink(self, s)
    }

    private func logOnce(_ key: String, _ s: String) {
        if key == lastLoggedMissing { return }
        lastLoggedMissing = key
        log(s)
    }
}

// MARK: - CBCentralManagerDelegate

extension BleCentral: CBCentralManagerDelegate {

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            log("蓝牙就绪")
            if keepAlive { ensureConnected() }
        case .unauthorized:
            log("✗ 蓝牙权限被拒绝：设置 → 隐私 → 蓝牙，打开本 App")
        case .poweredOff:
            log("✗ 系统蓝牙已关闭")
            connected = false
            ready = false
        case .unsupported:
            log("✗ 此设备不支持 BLE")
        default:
            break
        }
    }

    func centralManager(_ central: CBCentralManager,
                        willRestoreState dict: [String: Any]) {
        let restored = (dict[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral]) ?? []
        // 恢复列表里可能不止一台（诊断页扫过的设备也会被记着），
        // 必须先挑出我们记住的那台车机，否则会去连别人的设备。
        let hit = restored.first { $0.identifier == savedUuid } ?? restored.first
        if let p = hit {
            peripheral = p
            p.delegate = self
            connected = (p.state == .connected)
            log("后台恢复：拿回车机连接")
            if connected {
                // 进程被杀过再恢复时，特征引用和会话密钥都没了，光"连着"发不出指令。
                // 重新走一遍服务发现 → 订阅 → 握手，链路在就不会再花连接时间。
                // 保活心跳会在 ready 置位时重新挂上（见 ready = true 那一处）。
                ready = false
                chr = nil
                busKey = nil
                p.discoverServices(nil)
            } else {
                // 拿回了外周对象但链路是断的：照样把连接请求交出去，
                // 否则这次唤醒之后又回到「用户不打开 App 就永远连不上」。
                ready = false
                log("后台恢复：外周未连接，重新提交连接")
                ensureConnected()
            }
        } else {
            // 系统为蓝牙事件把 App 捞起来，但恢复状态里一个外周都没有
            // （很常见：车机在我们睡着的时候才广播）。此时如果不主动把连接请求
            // 交出去，这次唤醒就白费了，接下来只能等用户自己打开 App。
            connected = false
            ready = false
            log("后台恢复：没有拿到外周，主动补一次连接请求")
            ensureConnected()
        }
    }

    func centralManager(_ central: CBCentralManager,
                        didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any],
                        rssi RSSI: NSNumber) {
        sawAnyDevice = true
        let adv = advertisementData
        delegate?.bleDiscovered(self, peripheral, rssi: RSSI.intValue, adv: adv)

        if diagMode {
            // 诊断页只看不连，用户手动点
            return
        }
        // allowDuplicates 下一台设备每秒能报好几次，这里必须挡住，
        // 否则每次回调都 connect 一次，叠出多个会话。
        if connecting || peripheral.state == .connecting || peripheral.state == .connected {
            return
        }

        let advServices = (adv[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID]) ?? []
        let hasCarSvc = advServices.contains(BleCentral.svcCar)
        // 车机广播里不一定带 0xFFE0（实测同一台机器时有时无），
        // 但它的设备名就是 tid —— 日志里扫到的正是 `30071067124`。
        // 名字当第二指纹，首配就不用赌广播包内容了。
        let advName = (adv[CBAdvertisementDataLocalNameKey] as? String) ?? peripheral.name ?? ""
        let nameHit = !tid.isEmpty && advName == tid
        let saved = savedUuid

        if let s = saved {
            if peripheral.identifier == s {
                scanning = false
                scanGen += 1
                central.stopScan()
                self.peripheral = peripheral
                peripheral.delegate = self
                log("扫到已记住的车机，连接…")
                beginConnect(peripheral)
            }
            return
        }

        // 第一次用：认 0xFFE0 广播，或认设备名
        if hasCarSvc || nameHit {
            scanning = false
            scanGen += 1
            central.stopScan()
            self.peripheral = peripheral
            peripheral.delegate = self
            log("发现\(hasCarSvc ? "带 0xFFE0" : "名字匹配")的设备 \(advName)，连接校验…")
            beginConnect(peripheral)
        }
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        connecting = false
        self.peripheral = peripheral
        connected = true
        ready = false
        rssi = -127
        log("已连接 \(peripheral.name ?? "未命名") / \(peripheral.identifier.uuidString)")
        link("发现服务…")
        delegate?.bleConnected(self, true)
        peripheral.discoverServices(nil)
    }

    func centralManager(_ central: CBCentralManager,
                        didFailToConnect peripheral: CBPeripheral,
                        error: Error?) {
        connecting = false
        connected = false
        log("连接失败 \(error?.localizedDescription ?? "")")
        if busy && !done { fail("连接失败") }
        self.peripheral = nil
    }

    func centralManager(_ central: CBCentralManager,
                        didDisconnectPeripheral peripheral: CBPeripheral,
                        error: Error?) {
        connecting = false
        connected = false
        ready = false
        rssi = -127
        busKey = nil
        stopPing()
        delegate?.bleConnected(self, false)
        if busy && !done {
            fail("连接断开")
        } else {
            log("蓝牙断开 \(error?.localizedDescription ?? "")")
            link("蓝牙断开")
        }
        self.peripheral = peripheral   // 保留对象，方便下次直接 connect
    }
}

// MARK: - CBPeripheralDelegate

extension BleCentral: CBPeripheralDelegate {

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        if let e = error {
            fail("服务发现失败 \(e.localizedDescription)")
            return
        }
        let services = peripheral.services ?? []
        delegate?.bleServices(self, services)
        log("服务发现完成，共 \(services.count) 个")
        for s in services {
            log("  ├ \(s.uuid.uuidString)")
        }

        var foundCar = false
        for s in services {
            if s.uuid == BleCentral.svcCar {
                foundCar = true
                peripheral.discoverCharacteristics(nil, for: s)
            } else if s.uuid == BleCentral.svcBattery {
                peripheral.discoverCharacteristics(nil, for: s)
            }
        }
        if !foundCar {
            // 身份指纹：没有 0xFFE0/0xFFE1 就不是这台车
            log("✗ 没有 0xFFE0：这不是车机")
            fail("这台设备没有 0xFFE0/0xFFE1，不是车机")
            central.cancelPeripheralConnection(peripheral)
            self.peripheral = nil
        }
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didDiscoverCharacteristicsFor service: CBService,
                    error: Error?) {
        if let e = error {
            log("特征发现失败 \(e.localizedDescription)")
            return
        }
        for c in service.characteristics ?? [] {
            log("  │ \(service.uuid.uuidString) / \(c.uuid.uuidString) \(BleCentral.props(c))")
            if c.uuid == BleCentral.chrCar {
                chr = c
                // 首次校验成功：把 identifier 记下来，以后不再依赖广播
                Store.shared.put(StoreKey.peripheralId, peripheral.identifier.uuidString)
                Store.shared.put(StoreKey.peripheralName, peripheral.name ?? "")
                log("✓ 指纹命中 0xFFE0/0xFFE1，已记住这台车机")
                peripheral.setNotifyValue(true, for: c)
            } else if c.uuid == BleCentral.chrBattery {
                batteryChr = c
                peripheral.readValue(for: c)
            }
        }
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didUpdateNotificationStateFor characteristic: CBCharacteristic,
                    error: Error?) {
        if let e = error {
            fail("订阅通知失败 \(e.localizedDescription)")
            return
        }
        if characteristic.isNotifying {
            // 订阅确认一到就握手，不等固定延时
            log("已订阅通知，开始握手")
            handshake()
        }
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didWriteValueFor characteristic: CBCharacteristic,
                    error: Error?) {
        if let e = error {
            log("写入失败 \(e.localizedDescription)")
        }
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didUpdateValueFor characteristic: CBCharacteristic,
                    error: Error?) {
        guard let d = characteristic.value else { return }
        if characteristic.uuid == BleCentral.chrBattery {
            let b = [UInt8](d)
            if let first = b.first {
                // 这台车机从来不报电量：4 次连接、每次读回来都是 0x00。
                // 别把 0 当 0% 显示（会让人以为车要没电了），直接当无效值。
                if first > 0 && first <= 100 {
                    battery = Int(first)
                    log("车机电池 \(battery)%")
                } else {
                    battery = -1
                    logOnce("battery-invalid", "车机不报电量（读到 0x\(String(format: "%02X", first))），显示 —")
                }
            }
            return
        }
        if characteristic.uuid == BleCentral.chrCar {
            onFrame([UInt8](d))
        }
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didReadRSSI RSSI: NSNumber,
                    error: Error?) {
        if error != nil { return }
        rssi = RSSI.intValue
        lastSeen = CarAPI.nowMs()
        delegate?.bleRssi(self, rssi)
    }

    static func props(_ c: CBCharacteristic) -> String {
        var a: [String] = []
        let p = c.properties
        if p.contains(.read) { a.append("read") }
        if p.contains(.write) { a.append("write") }
        if p.contains(.writeWithoutResponse) { a.append("writeNR") }
        if p.contains(.notify) { a.append("notify") }
        if p.contains(.indicate) { a.append("indicate") }
        return "[" + a.joined(separator: ",") + "]"
    }
}


// ==========================================================================
//  SXKC/Auto/AutoEngine.swift  ——  自动化引擎（门位状态、小组件推送在这里）
// ==========================================================================

/// 自动模式引擎（iOS 版 1.14）。
///
/// ## 和 Android 的根本差异：这里一个定时器都没有
///
/// Android 必须自己管节拍（Handler 每 1.5 秒一拍）+ 主动断连睡觉，因为它的后台真的会
/// 把 CPU 叫醒、真的一直耗电。iOS 相反：`bluetooth-central` 后台模式下，BLE 连接由系统
/// 维持，App 进程被挂起时几乎不耗 CPU，只有车机推来一帧才会把它叫醒几毫秒。
///
/// 所以 1.11 那套「休眠状态机 + 运动传感器 + 兜底闹钟」在 iOS 上是**负优化**，
/// 主动断连反而会丢掉 iOS 最值钱的能力：系统级断线自动重连。这里有三个触发点：
///
/// 1. `bleConnected(true)` —— 连上（含系统后台自动重连）→ 判「该不该开锁」；
/// 2. `bleConnected(false)` —— 断开 → 判「该不该立刻锁车」；
/// 3. `bleArmed` —— 车机 3 秒一帧的状态帧，天然心跳 → 顺便判一次。
///
/// 人车分离时没有任何事件，引擎完全不跑。这就是 iOS 上的省电答案。
///
/// 平台限制（不是实现问题）：没有前台服务，App 被系统杀掉或手机重启后不会自己恢复，
/// 需要用户手动打开一次才能重新挂上。
final class AutoEngine: NSObject, ObservableObject {

    static let shared = AutoEngine()

    /// 构建指纹。
    ///
    /// 版本号来自 `project.yml`，那只是**一个文件**：把它传上去，界面立刻显示
    /// 新版本号，但源码可能一个都没传——于是出现「版本号 v1.19、行为还是 1.17」
    /// 这种最难查的情况。这个常量写在 .swift 里，只有源码真的进了仓库、真的
    /// 参与了编译，界面上才会跟着变。
    ///
    /// 每次改源码就换一个值，装完瞄一眼底部就知道装的是哪一次构建。
    static let buildTag = "b2e7ab"

    let ble = BleCentral()
    let api = CarAPI()

    // MARK: 对外状态（SwiftUI 直接订阅）

    @Published var logs: [String] = []
    @Published var connected = false
    @Published var rssi = -127
    @Published var armed = false
    @Published var armedKnown = false
    @Published var running = false
    @Published var acting = false
    /// 正在执行的是哪个方向：1 = 开锁，2 = 锁车，0 = 空闲。
    ///
    /// 1.53：界面靠它决定「哪个按钮转圈」。以前两个大按钮共用一个 `acting`，
    /// 点开锁时「锁车」也跟着变灰变字，观感像整个界面被锁住了。
    @Published var actingDir = 0
    @Published var powerText = ""
    @Published var car: CarAPI.Car?
    @Published var signedIn = false
    @Published var devName = ""
    /// 操作结果提醒（开锁/锁车/启动/熄火 的成功或失败）。
    /// 2.48：统一 3 秒后自动清空 —— 以前「✓ 锁车成功」会一直挂着，
    /// 只有启动/熄火那条走 25 秒、刷新结论走 90 秒，停留时长各不一致。
    @Published var lastResult = "" {
        didSet {
            guard !lastResult.isEmpty else { return }
            let s = lastResult
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
                guard let self = self else { return }
                if self.lastResult == s { self.lastResult = "" }
            }
        }
    }
    /// 1.48：远程启动/熄火进行中的标记，空串表示空闲，"start"/"stop" 表示正在等车机执行。
    /// 单独开一个而不是复用 `acting`：`acting` 也管锁车/开锁，界面上要显示的是
    /// 「按钮现在能不能点、点的是哪一条」，不能拿一个混着用的布尔值猜。
    @Published var engineBusy = ""
    /// 1.48：手动刷新进行中。用来把「刷新车辆状态」按钮变成「读取中…」并暂时禁用。
    @Published var refreshing = false
    /// 每次手动刷新递增一次。用来让「30 秒兜底解锁」只对它是哪一次生效，
    /// 免得连着点两次时，第一次的兜底定时器把第二次的状态提前抹掉。
    private var refreshSeq = 0
    /// 1.44：点「刷新车辆状态」后的结论，直接写在卡片上。
    ///
    /// 以前这个结论只进日志（要进诊断页才看得到），卡片上什么都不说，
    /// 用户只能盯着没变的数字猜「到底刷没刷」。现在这里写成一句话：
    /// 「✓ 位置已更新到 23:12」「✓ 车机在线（2 分钟前有上报），位置没变」
    /// 「✗ 车机没响应 · 最后上报 18:34（4 小时前）」。
    @Published var refreshNote = "" {
        didSet {
            guard !refreshNote.isEmpty else { return }
            let s = refreshNote
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
                guard let self = self else { return }
                if self.refreshNote == s { self.refreshNote = "" }
            }
        }
    }
    /// 打码后的当前账号，界面上显示「你登的是谁」
    @Published var accountText = ""

    // MARK: 定位（1.14 起）

    /// 「距车 8 米（误差 ±5 米）」这类文案
    @Published var distText = ""
    /// 定位授权 / 模式说明
    @Published var locText = ""
    /// 这一拍是不是用「定位」判的（界面上标「定位 / 蓝牙」）
    @Published var geoActive = false
    /// 后台定位开关，界面直接绑定
    @Published var locBackground = false

    // MARK: 车辆自锁后的自动开（1.55）

    /// 车辆自己上锁后是否允许自动再开一次（界面绑定）
    @Published var selfUnlockOn = true
    /// 自锁后等待秒数（界面绑定，1~10）
    @Published var selfUnlockSec: Double = 2

    // 1.50：`geoEnabled`（走远锁车开关）已删除 —— 见 `Store.geoOn`。

    // MARK: 双通道竞速 / 洗车模式 / 统计（1.16）

    /// 双通道竞速开关（界面绑定）
    @Published var raceEnabled = false
    /// 连上即开（1.28，界面绑定）
    @Published var connectUnlockEnabled = true
    /// 围栏降耗开关（界面绑定）
    @Published var fenceEnabled = false
    /// 通知与震动开关（界面绑定）
    @Published var notifyEnabled = false
    /// 门没关好就不自动落锁（v1.19）
    @Published var doorGuardEnabled = true
    /// 指令通道模式（1.26，界面绑定）：0 智能 / 1 仅蓝牙 / 2 仅网络
    @Published var chMode = Logic.MODE_SMART
    /// 洗车模式剩余文案；空串表示没开
    @Published var washText = ""
    /// 罚站率统计摘要
    @Published var statsText = ""
    /// 车门状态文案：未收到状态帧时是「车门：状态未知」，
    /// 收到之后在「全关 / 有门开着 / 尾箱开着」之间切换
    @Published var doorText = "车门：状态未知"
    /// 是否已经拿到过有效门位（决定文案用灰还是上色）
    @Published var doorShown = false
    /// 门或尾箱正开着（决定文案用橙色告警）
    @Published var doorAlert = false
    /// 车辆电源状态（1.30）：行驶中 / 已启动 / ACC 通电 / 熄火。
    /// 没拿到过状态时是「—」，不硬报「熄火」——那会在车其实启动着的时候骗人。
    @Published var vehStateText = "—"
    /// 1.32：车辆所在地名（高德逆地理）。没填 key 时一直是空串，界面就不显示这一行。
    @Published var placeText = ""
    private var placeAt: Int64 = 0
    private var placeLat = 0.0
    private var placeLng = 0.0
    /// 1.33：改 key 后的防抖任务，见 `resetPlaceCache()`
    private var placeReloadWork: DispatchWorkItem?
    /// 是否已经拿到过有效状态字（决定文案用灰还是上色）
    @Published var vehStateShown = false
    /// 1.76：这台是电车，没有发动机 / 怠速；车机 `vst` 的 0x10 位是「车辆已启动（READY）」位。
    /// 1.75：车辆没启动 / 云端旧缓存一律把显示车速归 0，
    /// 界面车速大字、方向、地图页、日记都读它，别再直接读 `car.speedKph`。
    @Published private(set) var liveSpeedKph = 0

    /// 1.71/1.76：车辆已启动（READY）/ 行驶中。车机在这个阶段会把「设防位」清 0
    /// （实测行驶 vst=000018A0，0x20 为 0），但这**不代表车门没锁** ——
    /// 车已经行车自动落锁。界面与提醒都按「已锁车」处理，别把未锁车挂在开车时。
    var driveRunning: Bool {
        return vehStateShown && (vehStateText == "已启动" || vehStateText == "行驶中")
    }

    /// 1.72：行驶中是否被手动解开了锁。行驶时车机设防位恒为 0，分不出锁没锁，
    /// 只能靠本机刚执行成功的开/锁指令记一笔；熄火或下次启动自动恢复「已锁」。
    @Published var driveUnlocked = false

    /// 1.72：行驶中最终该显示的锁态（true = 已锁车）
    var driveLocked: Bool {
        return driveRunning && !driveUnlocked
    }

    /// 1.81：车辆确实在行驶（已启动 / READY 且车速 > 0）。
    /// 原地通电不动的 READY 不算 —— 那种情况下人拿东西走开仍然允许自动锁车。
    /// 行驶中车机设防位恒 0（armed=false），自动「离开判定」不能套在正在开的车上。
    var drivingNow: Bool {
        guard driveRunning else { return false }
        return liveSpeedKph > 0 || (car?.moving ?? false)
    }

    /// 1.78：**发起**这一笔指令时，车辆是否已处于「已启动 / 行驶中」。
    ///
    /// `driveUnlocked` 必须按发起时刻记，不能按完成时刻 —— 停车时「连上即开」
    /// 刚发出去、人同时点火，完成回执时 `driveRunning` 已经变成 true，
    /// 就被误记成「行驶中手动解锁」，接下来整趟行驶一直显示未锁车
    /// （界面还挂着「开锁成功（蓝牙）」）。反过来说，只有真的在启动/行驶
    /// 阶段里发起的开锁才该算「行驶中未锁」。
    private var actionDriveAtStart = false
    /// 1.81：行驶中跳过自动锁车的日志节流（60 秒一条，别每帧刷）
    private var driveLockSkipAt: Int64 = 0
    /// 自动刷新状态开关（1.30，界面绑定）。只在前台跑，进后台自动停。
    @Published var autoRefreshEnabled = true
    /// 1.46：状态长连接开关（持久化到 Store，默认开）
    @Published var liveLinkOn = true

    // 诊断页
    @Published var diagDevices: [DiagDevice] = []
    @Published var diagServices: [String] = []
    @Published var diagScanning = false

    private let store = Store.shared
    private var st = Logic.St()
    /// 定位判据自己的计数（近/远拍数、离开起点）。与 Logic.St 分开存，
    /// 但 visited / unlockedThisVisit 这类「本次到访」语义每拍两边同步。
    private var geoSt = Geo.St()
    let loc = Loc()

    private var lastUnlockAt: Int64 = 0
    private var lastLockAt: Int64 = 0
    private var lastPollAt: Int64 = 0
    /// 这一次会话里有没有因为「蓝牙没信号」而提示过开定位。
    /// 不加这个标记的话，每次判定都弹一次授权框，等于把人烦死。
    private var geoAskedThisSession = false
    /// 上次因为定位回调跑完整判定的时刻 / 当时的距离。
    /// 定位一秒能来好几个点，每个点都跑一遍 evaluate 是「卡」的主要来源之一。
    private var lastGeoEvalAt: Int64 = 0
    private var lastGeoEvalDist = -1.0
    private var lastRssiValue = -127
    private var lastRssiAt: Int64 = 0
    private var rssiSmooth = -127
    /// 原始读数连续两拍走强（1.28）。判开锁的辅助信号：
    /// 平滑值还在半分钟前的位置时，趋势已经能说明「人正在靠近」。
    private var rssiTrendUp = false
    private var rssiPrevRaw = -127
    private var rssiPrevDelta = 0
    /// 蓝牙状态帧解出来的电源位（1.30）。车速只有网络才有，所以蓝牙这一路
    /// 先记 acc/eng，文案再和最近一次网络车速合并判断。
    private var bleAcc = false
    private var bleEng = false
    /// 自动刷新定时器。iOS 进后台必被挂起，所以它是「前台才有」的。
    private var autoRefreshTimer: Timer?
    /// 1.43：围栏守卫。和地图页、实时追踪都无关，App 在前台就每 60 秒判一次。
    private var fenceWatchTimer: Timer?
    /// 断连后那次「查状态 → 必要时锁车」的去重时刻。
    /// 链路抖动时断开/连上会来回好几次，不去重就会连发好几条查询。
    private var linkLostQueryAt: Int64 = 0
    /// 连上即开的等待令牌：连上后又断开、或已经用别的方式开过，就作废这一次。
    private var connectUnlockToken = 0
    private var reconnectFails = 0
    private var nextReconnectAt: Int64 = 0
    /// 是否在后台。省电退避、轮询节流都要看它 —— 之前这里写死成「前台」，
    /// 结果开着后台定位过夜时按 12 秒一次地重连 Bluetooth（见 Power 的注释）。
    private var isBackground = false
    /// 进后台时申请的那点收尾时间，用完要主动 end，否则会被系统强杀
    private var bgTask: UIBackgroundTaskIdentifier = .invalid
    /// 断线重试令牌：重新排一次就把旧的那次作废，避免每次断开都叠一个定时器
    private var reconnectToken = 0

    /// 自动锁车失败后的重试时刻；0 表示没有待重试的任务
    private var autoLockRetryAt: Int64 = 0
    /// 这一轮自动锁车已经失败几次（最多 3 次就停手，交给用户手动锁）
    private var autoLockFails = 0

    // MARK: 开锁后 10 分钟守夜（1.32）
    //
    // 用户要的边界很明确：开锁后 600 秒没开门，
    //   · 蓝牙还连着 → 不回锁（人可能就在车边，锁了会把人锁在外面）
    //   · 蓝牙已经断了 → 按「断开就锁」的既有规则处理
    // 所以这里只当一个计时器，不自己发明锁车条件。
    private var unlockWatchAt: Int64 = 0
    private var unlockDoorSeen = false
    private var unlockWatchDone = false
    private var unlockWatchTimer: Timer?
    /// 低电压提醒的冷却：6 小时内最多一条，停车时别反复弹
    private var lastBatteryNotifyAt: Int64 = 0
    /// 本次指令是不是用户手动点的。手动失败不自动重试，避免和用户抢方向盘
    private var pendingManual = false
    /// 这条指令在「网络 ↔ 蓝牙」之间已经互转了几次。最多一次，
    /// 否则两条都失败时会在两个回调里来回弹，把同一条指令发个没完。
    private var fallbackRound = 0
    /// 手动按钮上一次点击的时刻与方向（1.52）。
    /// 大按钮没有禁用态时，用户连点会真的发出多条；同方向 3 秒内只认第一条。
    ///
    /// 1.53：这个去重**只在上一次没失败时有效**。失败/超时立刻清零，
    /// 否则「点了没开 → 再点 → 被挡 3 秒」叠加起来就是用户说的卡顿。
    private var manualSameAt: Int64 = 0
    private var manualSameUnlock = false
    /// 1.53：上一条指令还在跑时点的手动操作，排在这里等它结束补发。
    /// 以前这种点击被 `guard !acting` 直接吞掉，界面上什么都没发生。
    private var manualQueued: Bool? = nil
    private var manualQueuedAt: Int64 = 0

    // MARK: 车机忙（返回 38）自动重试（1.68）
    /// 连续遇到 38 已重试的次数（最多 2 次）；成功或最终失败后归零
    private var busy38Retries = 0
    /// 重试排程令牌：期间若有新的指令发出，旧的排程作废
    private var busy38Seq = 0

    // MARK: 连接超时退避（1.68）
    /// 连续「连接超时，放弃本次」的次数
    private var connectTimeoutStreak = 0
    /// 冷却截止时刻（ms）：在此之前自动重连先不发起
    private var connectCoolUntil: Int64 = 0
    /// 冷却结束后补一次重连的令牌（重复排程时旧的回调作废）
    private var connectCoolToken = 0

    // MARK: 低频兜底扫描（2.17）
    // 背景：车机（加装一键启动）一直持续广播 BLE，但 iOS 的 bluetooth-central
    // 后台机制在「长时间没有匹配外设出现」后会逐步降频，可能几分钟甚至更久才扫一次。
    // 用户场景「熄火走人 1~2 小时再回来、期间没开软件」里，光靠系统级 willRestoreState
    // 可能等很久才连上。这里加一个每 10 分钟的轻量兜底：没连上且不在冷却期就 ensureConnected()
    // 补扫一次，扫到车机自动连上并解锁。频率极低，不触系统资源回收（不闪退）、几乎不耗电。
    private var backgroundScanTimer: Timer?

    // MARK: 状态变化提醒（1.64）

    /// 上一次的基准。首次收到任何一侧的数据只记下来，不提醒。
    private var chgReady = false
    private var chgArmed: Bool?
    private var chgDoor: Bool?
    /// 0 熄火 / 1 ACC 通电 / 2 已启动
    private var chgEngCat: Int?
    /// 最近一帧蓝牙状态帧的时刻：云端快照比它旧时不让云端插嘴
    private var chgBleAt: Int64 = 0
    /// 最近一条提醒的指纹与时刻：15 秒内同样的不重复弹
    private var chgLastKey = ""
    private var chgLastAt: Int64 = 0
    /// 最近一次发启动 / 熄火指令的时刻：自己点的结果不重复提醒
    private var engineCmdAt: Int64 = 0

    private var pendingUnlock = false
    private var pendingChannel = 0
    private var loginInFlight = false
    /// 会话代号：退出登录时 +1，用来作废「正在路上」的登录回调。
    /// 否则点退出的瞬间恰好有登录请求在飞，它回来会把旧账号的 tid/btkey 写回本地。
    private var sessionEpoch = 0
    /// 本次「到访」是否已经发过锁车指令。
    /// 一次到访只锁一次，不能因为车机抖动反复下发。
    private var lockedForThisVisit = false
    /// 1.99：**原地启动（READY）阶段确实锁上过车** 的记录。
    ///
    /// 现场（2026-12-27 17:14~17:18）：车启动着充电，人走开 → 蓝牙断开 → 自动锁车成功；
    /// 回来时蓝牙帧 flags=0x11：0x20 设防位是 0（车机在 READY 阶段固定清 0，不代表没锁），
    /// 旧逻辑既把状态当成「未锁」、又用 `driveRunning` 一刀切禁掉自动开锁，
    /// 结果站在车边永远不开，只能手动点。
    ///
    /// 现在：READY 且**静止**（!drivingNow）时，只要本次到访确实锁上过（自动锁车 /
    /// 云端或蓝牙报已锁），回来后按「已锁」参与自动开锁；开锁成功、熄火、退出自动模式即清。
    /// 行驶中（drivingNow）依然一律禁止自动开锁。
    private var readyAutoLocked = false
    /// 1.29：闸门挡住重复锁车时只打一条日志，别每拍刷屏
    private var lockSuppressLogged = false
    /// 最近一次发出的动作是不是开锁；回执核实用它判断「意图有没有被反向覆盖」
    private var lastActionUnlock = false

    // 蓝牙回执后的待核实状态（与 Android 1.10 对称）
    private var bleLockPending = false
    private var bleLockPendingAt: Int64 = 0
    private var lockFallbackRounds = 0
    private var bleUnlockPending = false
    private var bleUnlockPendingAt: Int64 = 0
    private var unlockFallbackRounds = 0

    // MARK: 双通道竞速（1.16）
    /// 这一笔是否正在竞速
    private var raceActive = false
    /// 竞速编号：迟到的回调靠它认出「这一轮已经结束了」
    private var raceId = 0
    /// 本轮已有几条通道返回失败
    private var raceArrived = 0
    /// 1.68：本轮竞速里两路各自的失败原因，用来识别「车机返回 38（忙）」后自动重试
    private var raceMsgs: [String] = []
    /// 先到的通道：0=未定，1=蓝牙，2=网络
    private var raceWinner = 0
    /// 竞速起点
    private var raceT0: Int64 = 0
    /// 本轮是开锁还是锁车
    private var raceUnlock = false
    /// 本轮是不是自动决策触发的（决定失败要不要重试、成功要不要通知）
    private var raceAuto = false
    /// 蓝牙那一路还在飞
    private var raceBlePending = false
    /// 下发时刻，用来算真实耗时
    private var actionT0: Int64 = 0

    // MARK: 洗车 / 门位（1.16）
    /// 上一次的洗车状态，只用来在进入 / 退出时打一条日志
    private var washWasOn = false
    /// 门位是否已知（收到过状态帧）
    private var doorKnown = false
    /// 是否有车门开着。这台车机不区分哪一扇，任一门开就是 true
    private var doorOpen = false
    /// 尾箱位（body[3] bit4）。1.22 起不再采信：三份实车日志里从没单独出现过，
    /// 而万一这个位另有含义就会永久拦住锁车。字段留着只为兼容旧接口。
    private var doorTrunk = false
    /// 最近一次拿到门位的时刻（ms）。超过 doorStaleMs 就不采信
    private var doorMs: Int64 = 0
    /// 上一次因为车门没关而拦下锁车的时刻，用来给通知限频
    private var doorBlockAt: Int64 = 0
    /// 锁车前为拿一份「新鲜门位」而主动连蓝牙的截止时刻。0 = 没在等
    private var doorWaitUntil: Int64 = 0
    /// 门位有效期：3 秒一帧，断开 / 省电之后会停在旧值上，过期就不能再拿它拦锁车
    private let doorStaleMs: Int64 = 30000

    // MARK: 网络指令待确认（1.22）
    /// 网络指令已受理、等状态帧确认。0 = 没有待确认的
    private var netPendAt: Int64 = 0
    /// 这条待确认的指令是不是开锁
    private var netPendUnlock = false
    /// 是不是自动决策触发的（决定确认后要不要发通知）
    private var netPendAuto = false
    /// 已经补发过几次
    private var netPendRounds = 0
    /// 最后没能确认：界面必须如实显示，而不是继续挂着「已锁车」
    @Published var netUnconfirmed = false
    /// 最近一次从状态帧拿到锁态的时刻。用来区分「指令之后真翻转」和「本来就等于期望值」
    private var lastArmedFrameAt: Int64 = 0
    /// 最近 15 秒收到的状态帧时刻，用来在拿不到 RSSI 时判断「链路是否干净」
    private var frameTimes: [Int64] = []
    /// 当前为什么不动手，直接显示在状态卡上
    @Published var whyText = ""

    /// 围栏半径（米）。只影响耗电与唤醒时机，不参与「10 米开锁 / 30 米锁车」的判定
    private let fenceRadiusM = 300.0

    // MARK: 初始化

    override init() {
        super.init()
        ble.delegate = self
        signedIn = !store.str(StoreKey.tid).isEmpty && !store.str(StoreKey.btkey).isEmpty
        devName = store.str(StoreKey.devname)
        accountText = AutoEngine.maskUser(store.str(StoreKey.user))
        ble.configure(tid: store.str(StoreKey.tid), btkeyHex: store.str(StoreKey.btkey))
        loc.onChange = { [weak self] in self?.onLocUpdate() }
        loc.onFence = { [weak self] inside in
            guard let s = self else { return }
            s.log(inside ? "进入车辆围栏 → 定位升到精细档" : "离开车辆围栏 → 定位降到粗档（省电）")
            s.evaluate("围栏变化")
        }
        locBackground = store.locBg
        raceEnabled = store.raceOn
        selfUnlockOn = store.selfUnlockOn
        selfUnlockSec = Double(store.selfUnlockSec)
        connectUnlockEnabled = store.connectUnlock
        doorGuardEnabled = store.flag(StoreKey.doorGuard, true)
        fenceEnabled = store.fenceOn
        notifyEnabled = store.notifyEnabled
        chMode = store.chMode
        locText = loc.statusText
        statsText = Stats.summary()
        Notify.shared.setup()
        // 1.43：围栏守卫不依赖任何页面。init 里不能直接排定时器（run loop 可能还没转），
        // 丢到主队列下一次循环再起。
        DispatchQueue.main.async { [weak self] in
            self?.startFenceWatch()
        }
        log("iOS 版启动")
        log("提示：iOS 拿不到车机 MAC，改用 0xFFE0 指纹 + 已记住的 identifier 连接")

        // 自动模式必须跨启动保留。
        //
        // `store.autoOn` 从 1.19 起就一直在写（start/stop 都写），但**从来没有
        // 任何地方读回来** —— 于是进程一结束 `running` 就回到初值 false，
        // 用户看到的就是「退出软件再打开，自动靠近开锁自己变成关闭」。
        // 安卓那边是在 MainActivity onCreate 里读 K_AUTO 重新拉起服务的，
        // iOS 缺的正是这一步。
        if signedIn && store.autoOn {
            beginAuto(restoring: true)
        } else if signedIn {
            whyText = "自动模式已关闭"
        }

        // 2.12：冷启动先读上次 A 账号车况缓存，顶部直接显示「已锁车 / 车机在线 / 熄火」，
        // 不再从「未锁车 / 未连接 / —」闪变到真实值。之后蓝牙 / 云端重连会静默覆盖。
        if signedIn, let st = store.loadACarState() {
            car = st.car
            armed = st.armed
            armedKnown = st.armedKnown
            vehStateText = st.vehStateText
            vehStateShown = st.vehStateShown
            placeText = st.placeText
            if st.car != nil {
                log("冷启动恢复上次车况（已锁/未锁 · 车机在线状态）")
            }
        }
    }

    /// 138****8888：够认出是谁，又不会在别人面前裸奔
    static func maskUser(_ u: String) -> String {
        if u.isEmpty { return "未登录" }
        let chars = Array(u)
        if chars.count == 11 {
            return String(chars[0..<3]) + "****" + String(chars[7..<11])
        }
        if chars.count > 6 {
            return String(chars[0..<3]) + "****" + String(chars[(chars.count - 2)...])
        }
        return u
    }

    // MARK: 会话

    func login(user: String, password: String, completion: @escaping (Bool, String) -> Void) {
        let passHash = Crypto.sha1Upper(password)
        store.put(StoreKey.user, user)
        store.put(StoreKey.passhash, passHash)
        accountText = AutoEngine.maskUser(user)
        let epoch = sessionEpoch
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try self.api.login(name: user, passHash: passHash)
                let tid = self.api.tid
                let btkey = self.api.btkey
                DispatchQueue.main.async {
                    guard epoch == self.sessionEpoch else { return }
                    self.store.saveSession(tid: tid, btkey: btkey,
                                           devName: self.api.devName, expire: self.api.expire)
                    self.devName = self.api.devName
                    self.signedIn = !tid.isEmpty && !btkey.isEmpty
                    self.ble.configure(tid: tid, btkeyHex: btkey)
                    self.car = self.api.lastReport
                    if let c = self.api.lastReport {
                        self.armed = c.armed
                        self.armedKnown = true
                    }
                    self.log("登录成功 \(self.api.devName)  tid=\(tid)")
                    completion(true, "登录成功")
                    self.refreshStatus()
                }
            } catch {
                DispatchQueue.main.async {
                    guard epoch == self.sessionEpoch else { return }
                    let m = (error as? LocalizedError)?.errorDescription ?? "\(error)"
                    self.log("✗ 登录失败 \(m)")
                    completion(false, m)
                }
            }
        }
    }

    private func ensureSession(_ done: @escaping (Bool) -> Void, retry: Int = 0) {
        if api.hasSession {
            done(true)
            return
        }
        let user = store.str(StoreKey.user)
        let pass = store.str(StoreKey.passhash)
        guard !user.isEmpty, !pass.isEmpty else {
            done(false)
            return
        }
        if loginInFlight {
            // 1.41：以前这里是直接 return，把 done 丢掉 —— 正赶上自动重登时点刷新，
            // 界面就永远等不到回调，看着像「点了没反应」。改成排队等它回来，
            // 最多等 6 次（约 4.8 秒），超时才判失败。
            guard retry < 6 else { done(false); return }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
                self.ensureSession(done, retry: retry + 1)
            }
            return
        }
        loginInFlight = true
        let epoch = sessionEpoch
        DispatchQueue.global(qos: .userInitiated).async {
            var ok = false
            do {
                try self.api.login(name: user, passHash: pass)
                ok = true
            } catch {
                self.log("✗ 自动重登失败 \(error.localizedDescription)")
            }
            DispatchQueue.main.async {
                guard epoch == self.sessionEpoch else {
                    // 登录回来时已经退出登录了：这份结果属于上一个账号，一律作废
                    self.loginInFlight = false
                    return
                }
                self.loginInFlight = false
                if ok {
                    self.store.saveSession(tid: self.api.tid, btkey: self.api.btkey,
                                           devName: self.api.devName, expire: self.api.expire)
                    self.ble.configure(tid: self.api.tid, btkeyHex: self.api.btkey)
                }
                done(ok)
            }
        }
    }

    // MARK: 自动模式

    func start() { beginAuto(restoring: false) }

    /// 真正的开启动作。`restoring` 只影响第一条日志文案。
    ///
    /// 拆出来的原因：冷启动时要把上次开着的自动模式接回来，而「接回来」必须和
    /// 手动点开**完全一样**。只写 `running = true` 是不够的 —— 那样界面显示
    /// 「已开启」，但保活心跳、定位、重连一个都没挂上，等于假装开着：
    /// 用户以为靠近会开锁，走到车边却毫无反应，比明确显示"关闭"更糟。
    private func beginAuto(restoring: Bool) {
        guard !running else { return }
        running = true
        store.autoOn = true
        ble.clearDiagMode()
        ble.setKeepAlive(true)
        if restoring {
            log("↻ 自动模式按上次的状态恢复开启（离开 App 前是开着的）")
        } else {
            log("▶ 自动模式开启（蓝牙优先：连着就判、不取 GPS；断了才用定位兜底）")
        }
        log("· 构建 \(AutoEngine.buildTag) · 门位解析已启用")
        ensureSession { ok in
            if !ok { self.log("⚠︎ 没有有效会话，网络通道不可用（蓝牙仍可用）") }
        }
        // 开启自动模式 = 用户现在就要用，退避计数从头算
        reconnectFails = 0
        nextReconnectAt = 0
        resetConnectBackoff()
        // 注意：这里**不再**预启动定位。1.25 起定位只在「蓝牙没信号」时才拉起，
        // 由 decideAction 按需启停。启动时先连蓝牙，连上就一分钱定位电都不花。
        ble.ensureConnected()
        startAutoRefresh()
        // 1.46：顺手把状态长连接挂上。它比 5 分钟一次的自动刷新快得多
        // （15 秒一拍、单次 0.03 秒），但两者不冲突：长连接只管读数，
        // 自动刷新负责那些「到点了该做判断」的周期性动作。
        startLiveLink()
        // 2.17：低频兜底扫描。车机一直广播，这个兜底保证人长时间离开后
        // 回来也能在最多 10 分钟内自动连上并解锁。
        startBackgroundScan()
    }

    func stop() {
        guard running else { return }
        running = false
        store.autoOn = false
        ble.setKeepAlive(false)
        // 关掉自动模式后，任何"待核实补发"都不该再发生
        bleLockPending = false
        bleUnlockPending = false
        lockFallbackRounds = 0
        unlockFallbackRounds = 0
        st.visited = false
        st.unlockedThisVisit = false
        st.flipAt = 0
        st.flipRssi = -127
        st.awayTicks = 0
        st.lastNearAt = 0
        geoSt = Geo.St()
        lockedForThisVisit = false
        readyAutoLocked = false
        lockSuppressLogged = false
        reconnectToken += 1          // 作废挂着的那次断线重试
        reconnectFails = 0
        nextReconnectAt = 0
        busy38Retries = 0
        busy38Seq += 1
        autoLockRetryAt = 0
        autoLockFails = 0
        // 1.32：关掉自动模式，开锁守夜也一并收掉，否则 10 分钟后还会去查一次
        stopUnlockWatch()
        loc.stop()
        stopAutoRefresh()
        stopLiveLink()
        stopBackgroundScan()
        geoActive = false
        distText = ""
        log("■ 自动模式关闭")
        powerText = ""
        // 不清的话，状态卡会一直挂着关掉之前那句「在车旁 · 车是锁着的状态」，
        // 看着像还在工作。
        whyText = "自动模式已关闭"
    }

    // MARK: 退出登录（换账号）

    /// 退出前清场。只动内存与蓝牙，不动账号存储 —— 那一步由 `logout()` 负责，
    /// 因为它和界面上的二次确认是同一个动作。
    private func resetForLogout() {
        sessionEpoch &+= 1
        stop()
        loginInFlight = false
        connected = false
        armedKnown = false
        armed = false
        vehStateText = "—"
        vehStateShown = false
        driveUnlocked = false
        liveSpeedKph = 0
        rssi = -127
        rssiSmooth = -127
        lastRssiValue = -127
        lastRssiAt = 0
        frameTimes.removeAll()
        lastUnlockAt = 0
        lastLockAt = 0
        lastPollAt = 0
        lastNetAt = 0
        netRetried = false
        netPendAt = 0
        netUnconfirmed = false
        chgReady = false
        chgArmed = nil
        chgDoor = nil
        chgEngCat = nil
        chgBleAt = 0
        chgLastKey = ""
        chgLastAt = 0
        raceMsgs.removeAll()
        busy38Retries = 0
        resetConnectBackoff()
        engineCmdAt = 0
        doorWaitUntil = 0
        whyText = ""
        lastResult = ""
        car = nil
        // 2.12：退出登录时清空 A 账号车况缓存，换账号不留旧车锁态
        Store.shared.clearACarState()
        lockedForThisVisit = false
        readyAutoLocked = false
        lockSuppressLogged = false
        api.uid = ""
        api.ssk = ""
        api.tid = ""
        api.btkey = ""
        api.devName = ""
        api.expire = 0
        api.lastReport = nil
        ble.releaseSession()
    }

    /// 界面上的「退出登录」。车机记录默认保留，见 Store.logout 的注释。
    func logout(forgetDevice: Bool = false) {
        log("▶ 退出登录\(forgetDevice ? "，并忘记车机" : "，车机记录保留")")
        resetForLogout()
        store.logout(forgetDevice: forgetDevice)
        signedIn = false
        devName = ""
        accountText = AutoEngine.maskUser(store.str(StoreKey.user))
    }

    // MARK: 决策（只在事件里跑，绝不自己派定时器）

    /// iOS 没有前台服务，`Timer` 进后台必被挂起。所以这里不再有"每 1.5 秒一拍"，
    /// 改为由 BLE 事件驱动：连上、断开、状态帧、RSSI 回调。
    ///
    /// 判定本身全在 `decideAction` 里（1.25 起）：蓝牙有信号就只看蓝牙、定位停着；
    /// 只有蓝牙没了才拉起定位判距离。
    private func evaluate(_ reason: String) {
        let now = CarAPI.nowMs()
        let cfg = store.cfg

        // 1.99：READY 原地锁上过（readyAutoLocked）且没被手动解过 → 判定按「已锁」看。
        // 车机在启动/READY 阶段把设防位固定清 0，不能直接拿 raw armed 当「没锁」。
        let readyLock = driveRunning && !drivingNow && readyAutoLocked && !driveUnlocked
        st.connected = ble.isConnected
        st.armedKnown = armedKnown || readyLock
        st.armed = armed || readyLock
        st.moving = car?.moving ?? false
        st.busy = ble.busy || acting
        st.fresh = ble.lastSeenMs > 0 && (now - ble.lastSeenMs) < cfg.freshMs
        st.now = now
        st.lastSeen = ble.lastSeenMs
        st.lastUnlockAt = lastUnlockAt
        st.lastLockAt = lastLockAt
        // `st.rssi` 由 decideAction 按「有没有新鲜 RSSI」折算后再用，这里不重复算。

        // 断线后按退避重连（人车分离时不要 4 秒一次地空转）
        // 1.68：连续连接超时后的冷却期内不自动重连（否则每次事件/回前台都白等 10 秒）
        if running && !ble.isConnected && !ble.busy && now >= nextReconnectAt
            && autoConnectAllowed(now) {
            let d = Power.reconnectDelayMs(fails: max(1, reconnectFails),
                                           screenOn: screenOn, background: isBackground)
            nextReconnectAt = now + d
            reconnectFails = min(reconnectFails + 1, 6)
            ble.ensureConnected()
        }

        // 洗车 / 代客模式：只暂停自动判定，手动按钮照旧
        let wash = store.washUntil > now
        if wash != washWasOn {
            washWasOn = wash
            if wash {
                log("洗车 / 代客模式：暂停自动开锁与锁车 \(max(1, (store.washUntil - now) / 60000)) 分钟（手动照常）")
            } else {
                log("洗车 / 代客模式结束，恢复自动判定")
            }
        }
        washText = wash ? "洗车模式 · 剩余 \(max(1, (store.washUntil - now) / 60000)) 分钟" : ""

        // 等开锁的窗口里把采样提到 2 秒。开完锁（或车本来就是开的）立刻回 5 秒 ——
        // 不能在车边整天 2 秒一次地读，那点电全花在这上面了。
        //
        // 1.52：车刚自锁的 10 秒是例外 —— 方向门控要拿这几秒的信号走向判断
        // 「站着」还是「走人」，采样掉到 5 秒就看不清了。10 秒后照常收敛。
        let observingFlip = st.flipAt > 0 && (now - st.flipAt) < 10_000
        ble.setFastRssi(running && ble.isConnected && armed
                        && (!st.unlockedThisVisit || observingFlip))

        // 判定全在 decideAction 里（1.25）：蓝牙优先，接不上才转定位。
        let rawAct = wash ? Logic.NONE : decideAction(now: now, cfg: cfg)
        // 1.81：行驶中不自动锁车 —— 启动后车机设防位恒 0（armed=false），
        // 手机信号一弱 / 蓝牙一断，awayMs 一到就满足「离开 + 未锁」，
        // 会往正在开的车连续下发锁车，还会把行驶中手动开的锁覆盖回「已锁车」。
        let act: Int
        if rawAct == Logic.LOCK && drivingNow {
            if now - driveLockSkipAt > 60_000 {
                driveLockSkipAt = now
                log("· 车辆行驶中 → 跳过自动锁车（行车自动落锁，不重复下发）")
            }
            act = Logic.NONE
        } else {
            act = rawAct
        }
        let src = geoActive ? "定位" : "蓝牙"
        if act == Logic.UNLOCK {
            if drivingNow {
                // 1.99：只在真的行驶中拦。原地 READY（充电 / 等人，速度 0）不再一刀切，
                // 否则「启动着充电 → 走开自动锁 → 回来」永远开不了（2026-12-27 现场）
                log("◇ 判定（\(reason) · \(src)）：车辆行驶中 → 不自动开锁")
            } else {
                log("◇ 判定（\(reason) · \(src)）：靠近且已锁 → 开锁")
                requestAction(unlock: true, auto: true)
            }
        } else if act == Logic.LOCK {
            // 门没关严就落锁 == 没锁。
            // 门位超期（断连 / 省电熄屏 / 刚启动还没收到状态帧）一律当"未知"，
            // 不拦锁车 —— 拿一份过期数据把车卡住不让锁，比不拦更危险。
            let nowMs = CarAPI.nowMs()
            var doorFresh = doorKnown && (nowMs - doorMs) < doorStaleMs

            // ── 先补一份新鲜门位（1.22）──
            // 走网络锁车时蓝牙通常已经断开，门位必然过期，门闸就被整个跳过 ——
            // 而「人走远了、门没关严」恰恰是最需要门闸的场景。
            // 所以先主动连一次蓝牙，最多等 8 秒；拿到状态帧就按真实门位判，
            // 等不到才放行，并如实记一条日志。
            var holdForDoor = false
            if store.flag(StoreKey.doorGuard, true), !doorFresh, ble.hasSavedTarget {
                if doorWaitUntil == 0 {
                    doorWaitUntil = nowMs + 8000
                    log("锁车前门位未知 → 先连蓝牙拿一次门位（最多等 8 秒）")
                    ble.ensureConnected()
                    whyText = "正在确认车门状态"
                    holdForDoor = true
                } else if nowMs < doorWaitUntil {
                    holdForDoor = true
                } else {
                    doorWaitUntil = 0
                    log("⚠ 8 秒内没拿到门位 → 按门位未知处理，照常锁车")
                }
            }

            if holdForDoor {
                // 这一拍本来要锁，现在先等门位：不写 lastLockAt、不进冷却
            } else {
                doorFresh = doorKnown && (CarAPI.nowMs() - doorMs) < doorStaleMs
                if store.flag(StoreKey.doorGuard, true),
                   Logic.doorBlocksLock(doorKnown: doorFresh, doorOpen: doorOpen) {
                    whyText = "车门开着，暂停锁车"
                    log("⚠ 检测到车门没关好，本轮不落锁（关好后会自动补锁）")
                    if store.notifyEnabled, nowMs - doorBlockAt > 60000 {
                        doorBlockAt = nowMs
                        Notify.shared.doorBlocked()
                    }
                } else {
                    log("◇ 判定（\(reason) · \(src)）：确认离开 → 锁车")
                    requestAction(unlock: false, auto: true)
                }
            }
        }

        // 到点的锁车重试。只在 App 还活着时有效：后台被挂起时这里不会执行，
        // 所以重试失败不影响「断开后由定位判距离」那条主路。
        if running, autoLockRetryAt > 0, now >= autoLockRetryAt, !acting, !wash {
            autoLockRetryAt = 0
            if !armed && st.visited && !drivingNow {
                log("↻ 到点重试自动锁车（第 \(autoLockFails)/3 次）")
                requestAction(unlock: false, auto: true)
            } else {
                autoLockFails = 0
            }
        }

        updatePowerText()
        refreshWhy(now)
        checkVerify(now: now)
    }

    /// 算出「现在为什么不动手」，直接显示在状态卡上。
    ///
    /// 1.22 新增。以前这些理由只写在日志里，用户想知道「刚才走到车边为什么没开锁」
    /// 只能去诊断页逐条翻 —— 而这恰恰是最常被问的问题。
    private func refreshWhy(_ now: Int64) {
        if !running { whyText = "自动模式已关闭"; return }
        if store.washUntil > now { whyText = "洗车代客已暂停"; return }
        if drivingNow { whyText = "行驶中已暂停"; return }
        if netPendAt > 0 { whyText = "已发指令等确认"; return }
        if doorWaitUntil > 0 { whyText = "正在确认车门状态"; return }
        if store.chMode == Logic.MODE_BLE && !ble.isConnected {
            whyText = "蓝牙重连中"
            return
        }
        if !armedKnown { whyText = "还没收到车锁状态"; return }

        // ── 蓝牙有信号：主路径，正常状态不必解释 ──
        if ble.isConnected {
            if st.unlockedThisVisit && armed {
                // flipAt > 0 是「车辆自己锁上的」；否则是你在车边用手机锁的
                if st.flipAt > 0 {
                    // 1.54：自锁放行每次到访只有一次额度，用完就直说，
                    // 别让用户以为「再等两秒它就会开」而站在车边等成罚站。
                    // 1.55：等待秒数与总开关都可以在设置里改，文案跟着走。
                    if !selfUnlockOn {
                        whyText = "自锁后自动开关闭"
                    } else if st.flipUnlockUsed {
                        whyText = "本次已自动开过"
                    } else {
                        whyText = "\(Int(selfUnlockSec))秒后自动开"
                    }
                } else {
                    whyText = "走开再回来才开"
                }
                return
            }
            if isNearNow() {
                let readyLock = driveRunning && !drivingNow && readyAutoLocked && !driveUnlocked
                if !armed && !readyLock {
                    whyText = "在车旁，车开着"
                } else if st.unlockedThisVisit {
                    whyText = "走开再回来才开"
                } else {
                    whyText = "在车旁，开锁冷却中"
                }
            } else {
                // 1.26：把「差多少」直接写出来。用户在门口罚站时，最想知道的
                // 就是「-75 差 3dB 到不了 -72」，而不是一句「蓝牙已连接」。
                let r = rssiSmooth
                if r > -120 && r < store.cfg.thr {
                    whyText = "信号不足，再靠近"
                } else {
                    whyText = "走开 \(store.cfg.awayMs / 1000) 秒自动锁"
                }
            }
            return
        }

        // ── 蓝牙没信号：判据只有「断开够久」（1.50 删掉了定位判距）──
        whyText = "离开 \(store.cfg.awayMs / 1000) 秒后锁车"
        if !armed && !st.visited { whyText = "没靠近过，不自动锁"; return }
        if doorKnown && (now - doorMs) < doorStaleMs && doorOpen {
            whyText = "车门开着，暂停锁车"
            return
        }
        whyText = ""
    }

    // MARK: 定位判据

    /// 把「车机位置 + 手机位置 + 蓝牙佐证」拼成一次判定的输入。
    ///
    /// 三份数据各有各的坑，全部在 `Geo.usable` 里挡：
    /// - 车机位置：没定位成功时平台会回 `0,0`，必须挡掉；
    /// - 手机位置：精度差、时间旧都不算数；
    /// - 蓝牙：既能佐证「贴着车」，也能否决「已离开」。
    private func buildGeo(_ now: Int64, _ cfg: Logic.Cfg, _ gcfg: Geo.Cfg) -> Geo.St {
        var g = geoSt
        g.now = now
        g.armedKnown = armedKnown
        g.armed = armed
        g.moving = car?.moving ?? false
        g.busy = ble.busy || acting
        g.visited = st.visited
        g.unlockedThisVisit = st.unlockedThisVisit
        g.lastUnlockAt = lastUnlockAt
        g.lastLockAt = lastLockAt

        if let c = car {
            let clat = Double(c.lat) ?? 0
            let clng = Double(c.lng) ?? 0
            if Geo.valid(clat, clng) {
                g.carValid = true
                g.carLat = clat
                g.carLng = clng
                g.carLocAt = c.reportedAt
            } else {
                g.carValid = false
            }
        } else {
            g.carValid = false
        }

        g.phoneValid = loc.fixAt > 0 && loc.acc > 0 && loc.acc < 9999
        g.phoneLat = loc.lat
        g.phoneLng = loc.lng
        g.phoneAcc = loc.acc
        g.phoneFixAt = loc.fixAt
        g.dist = (g.carValid && g.phoneValid)
            ? Geo.distance(g.phoneLat, g.phoneLng, g.carLat, g.carLng)
            : Double.nan

        let rssiFresh = lastRssiAt > 0 && (now - lastRssiAt) < Logic.RSSI_FRESH_MS
        g.bleNear = ble.isConnected && rssiFresh && lastRssiValue >= cfg.thr
        // 否决权有两条限权，缺一不可：
        //   ① 信号必须没比「靠近门限」弱太多 —— 穿墙的弱信号不算贴着车；
        //   ② 否决最多持续 vetoMaxMs —— 人上楼待一夜不能一夜不锁车。
        // -120 以下是从没读到过 RSSI 的哨兵值（默认 -127），此时保守地保留否决，
        // 因为刚连上还没读到读数，半秒后就有真值了。
        let rssiKnown = lastRssiValue > -120
        let vetoRaw = ble.isConnected && rssiFresh
            && (!rssiKnown || lastRssiValue >= cfg.thr - gcfg.vetoSlackDb)
        if vetoRaw {
            if g.vetoSince == 0 { g.vetoSince = now }
            g.bleVeto = (now - g.vetoSince) < gcfg.vetoMaxMs
        } else {
            g.vetoSince = 0
            g.bleVeto = false
        }
        return g
    }

    /// 蓝牙优先、定位兜底（1.25 重写）。
    ///
    /// 上一版是「定位可用就按距离判」，代价是定位常开：fine 档每秒要 GPS 点，
    /// 每来一个点就触发一次完整 evaluate（建 geo、算距离、推小组件、跑核实），
    /// 人走一步就是一轮。实测一天下来又热又卡。而它换来的精度其实没必要 ——
    /// 蓝牙 RSSI 判「在不在车旁」比 10 米 GPS 准得多。
    ///
    /// 现在的三条规则（1.28）：
    /// 1. **蓝牙一连上** → 立刻下发开锁（「连上即开」，见 `unlockOnConnect`）。
    /// 2. **蓝牙有可用信号**（连着、帧新鲜、RSSI ≥ 门限-6）→ 只按蓝牙判，
    ///    用**未平滑**读数 + 上升趋势；并且**把定位整个停掉**。省电主要来源。
    /// 3. **蓝牙没信号** → 只按「断开够久」判离开。1.50 起定位完全不参与判定。
    private func decideAction(now: Int64, cfg: Logic.Cfg) -> Int {
        let rssiFresh = lastRssiAt > 0 && (now - lastRssiAt) < Logic.RSSI_FRESH_MS
        st.rssiFresh = rssiFresh
        // ── 1.28：判开锁用**未平滑**的原始读数 ──
        //
        // 平滑公式是 (3×旧 + 新)/4，样本 5 秒一个，时间常数 17 秒。从 -80 爬到 -72
        // 需要 6 个样本 = 30 秒。也就是说人已经贴在车门上，判定还在用半分钟前的
        // 信号值 —— 这是「每天都罚站」最直接的一条。
        // 判锁车仍然用平滑值（见下面 bu / farLock）：那边要的是稳，不是快。
        let rawUsable = rssiFresh && lastRssiValue > -120
        st.rssi = rawUsable ? lastRssiValue : rssiSmooth
        st.rssiTrendUp = rssiTrendUp

        // 完全读不到读数时退回「状态帧判近」：车机省电、刚回连时状态帧还在推，
        // 人就在车边，只是没过 RSSI。
        if !rssiFresh, Logic.nearAssumeByLink(rssi: st.rssi, thr: cfg.thr,
                                              fresh: false, frameCount: recentFrameCount(now)) {
            st.rssi = cfg.thr
        }

        // 共享状态（visited / unlockedThisVisit / lastNearAt）必须一直维护，
        // 否则「走开再回来」的语义会丢。动作由下面的策略决定，不由它决定。
        let bleAct = Logic.decide(&st, cfg)
        // 1.29：这一拍判近 = 人回到车边 = 新的一次到访，解除「本次已锁过」的抑制。
        // 锁车成功那一拍 lastNearAt 还是上一次判近的旧值，不会把闸门误清掉。
        if st.lastNearAt == now {
            lockedForThisVisit = false
            lockSuppressLogged = false
        }

        // ── 仅蓝牙模式：定位完全不参与 ──
        // 用户选「纯蓝牙」要的就是：不取 GPS、不发网络。判定全交给 RSSI 与状态帧，
        // 锁车退回「断开够久」。这里必须提前返回，否则下面会照样拉起定位。
        if store.chMode == Logic.MODE_BLE {
            stopGeoForBle()
            return bleAct
        }

        // ── 刚连上、还没读到第一个 RSSI：这一拍什么都不判 ──
        // 否则会掉进「蓝牙不可用 → 拉定位 → 判是否该锁车」，在下发「连上即开」
        // 之前先发一条锁车指令（acting 被占住，开锁反而被跳过）。
        if ble.isConnected && lastRssiAt == 0 {
            stopGeoForBle()
            return bleAct == Logic.UNLOCK ? Logic.UNLOCK : Logic.NONE
        }

        // 判「蓝牙可用」用的是宽松得多的窗口（60 秒），不是 RSSI 新鲜窗口（10 秒）。
        // 读不到读数不等于信号没了：iOS 后台会限流 readRSSI，拿 10 秒当断线
        // 会让定位反复启停，省下的电又全花回 GPS。
        let heldFresh = lastRssiAt > 0 && (now - lastRssiAt) < Logic.BLE_USABLE_HOLD_MS
        let bu = Logic.bleUsable(connected: ble.isConnected, rssiFresh: heldFresh,
                                 rssi: rssiSmooth, unlockThr: cfg.thr)

        if bu {
            // ── 蓝牙够用（≥ 门限 - 6dB）：一个 GPS 点都不取 ──
            //
            // 1.28 删掉了「定位兜底开锁」，所以弱连接不再需要精细定位 ——
            // 开锁与否全交给上面的 bleAct（未平滑值 + 上升趋势）。
            // 地库里 GPS 本来也给不出 ±30 米的精度，那段兜底从来没真正生效过。
            stopGeoForBle()
            // 蓝牙可用时绝不锁车：人可能就在车边，只是信号被口袋挡住。
            // 之前这里直接 return bleAct，弱信号站久了会被判「离开 30 秒」而落锁。
            return bleAct == Logic.UNLOCK ? Logic.UNLOCK : Logic.NONE
        }

        // ── 蓝牙不可用：离开判定只剩一条 —— 「断开够久」（1.50）──
        //
        // 原来这里会拉起 GPS、比 100 米才锁。删掉的原因见 `Store.geoOn`：
        // 城区漂移把「在车边」算成「走远了」，车机停车后 183 秒才上报一次，
        // 拿不到新鲜锁态就反复重发 —— 用户看到的就是「它一直在锁」。
        // 现在不启动定位、不看距离，「蓝牙断开 + awayMs」就是全部判据。
        let awayLong = st.lastNearAt > 0 && (now - st.lastNearAt) > cfg.awayMs

        if awayLong {
            // 1.29：这条捷径不经过 decide，必须自己把闸门补齐。否则锁车成功后
            // 条件依旧成立，每一拍都会再下发一条锁车（本次到访已锁过 / 车已锁 /
            // 冷却期内，三种情况都不该再发）。
            guard Logic.allowFarLock(armedKnown: armedKnown, armed: armed,
                                     lockedThisVisit: lockedForThisVisit,
                                     now: now, lastLockAt: lastLockAt,
                                     cooldownMs: cfg.lockCooldownMs) else {
                if !lockSuppressLogged {
                    lockSuppressLogged = true
                    log("· 本次到访已锁过（或车已锁 / 冷却中）→ 不再重复下发锁车")
                }
                return Logic.NONE
            }
            lockSuppressLogged = false
            return Logic.LOCK
        }

        return Logic.NONE
    }

    /// 蓝牙有信号时把定位停掉。**这是这一版省电的主要来源**：
    /// 原先定位一路常开，人在车旁一天几百次采点；现在只有在车机连不上时才有 GPS。
    private func stopGeoForBle() {
        // 界面状态先清：即使定位本来就没跑（仅蓝牙模式），也要把「距车 xx 米」
        // 这类上一轮的残留清掉，否则用户会拿一个不再更新的数当实时值。
        if geoActive || !distText.isEmpty {
            geoActive = false
            // 距离必须跟着一起清掉：定位停了之后这个数不会再更新，
            // 留着「距车 320 米」比留一个空格更糟。
            distText = ""
        }
        guard loc.running else { return }
        loc.stop()
        log("· 停掉定位（不再取 GPS 点）")
    }

    /// 门限的简写，只给日志用
    private var cfgThr: Int { return store.cfg.thr }

    // 1.50：`startGeoForFar()` 和 `tuneGeoMode(_:)` 已删除。
    //
    // 这两个函数是「蓝牙断开 → 拉起 GPS 粗档 → 比 100 米 → 判锁车」的全部实现。
    // 走远锁车删掉后它们没有任何调用点，留着只会让人以为自动判定还在用定位。
    // 自动模式现在一次 GPS 都不取；要看距离/位置走地图页，那边有独立的定位。

    private func updateDistText(_ g: Geo.St) {
        var t: String
        let valid = g.carValid && g.phoneValid && !g.dist.isNaN
        if valid {
            t = Geo.distanceText(g.dist) + String(format: "（误差 ±%.0f 米）", max(0, g.phoneAcc))
        } else if !loc.authorized {
            t = "定位未授权"
        } else if !g.carValid {
            t = "车机没有回传定位"
        } else if loc.fixAt <= 0 {
            t = "正在定位…"
        } else {
            t = "定位数据过期"
        }
        if t != distText { distText = t }
        let lt = loc.statusText
        if lt != locText { locText = lt }
    }

    // 2.01：小组件已删除。原来的 `pushWidget(force:)`（写 App Group 快照 +
    // `WidgetCenter.reloadAllTimelines()`）连同 `SharedKit.swift` 一起拿掉了 ——
    // 没有第二个进程要读这份快照，写它只是白耗电、白刷 WidgetKit 的每日刷新预算。

    /// 定位更新回调。前台每移动几米一次；后台模式下由系统唤醒 App 时也会来。
    ///
    /// 1.25 起加了节流：定位一秒能来好几个点，而完整的 `evaluate` 要建 geo、算距离、
    /// 跑一遍核实。每个点都跑等于拿几十次重复计算换一个不会变的结论 ——
    /// 卡顿和发热有一半来自这里。现在只在「距离明显变了（20 米）」或者
    /// 「过了 20 秒」时才真的判一次。
    private func onLocUpdate() {
        let now = CarAPI.nowMs()
        let g = buildGeo(now, store.cfg, store.geoCfg)
        updateDistText(g)
        guard running else { return }
        let moved = lastGeoEvalDist < 0 || abs(g.dist - lastGeoEvalDist) >= 20
        if moved || now - lastGeoEvalAt >= 20000 {
            lastGeoEvalAt = now
            lastGeoEvalDist = g.dist
            evaluate("定位更新")
        }
    }

    /// 只给「用户手动要求」用的一处：切前后台模式时要让新参数立刻生效。
    /// 自动判定路径**不再使用定位**（1.50 删掉了走远锁车），这里只服务地图/围栏。
    private func startLoc() {
        loc.setBackground(store.locBg)
        loc.askPermission()
        loc.start()
        locText = loc.statusText
        log("▶ 定位已启动（\(loc.statusText)）")
    }

    /// 界面切换「仅前台 / 前台+后台」
    func setLocBackground(_ on: Bool) {
        store.locBg = on
        locBackground = on
        loc.setBackground(on)
        if on && !loc.authorized { loc.askPermission() }
        if on && loc.auth == .authorizedWhenInUse {
            log("⚠︎ 要后台定位，请在系统弹窗里选「始终允许」")
        }
        log(on ? "▶ 定位模式：前台 + 后台（锁屏也判距）" : "▶ 定位模式：仅前台（切后台停定位）")
        locText = loc.statusText
        // 不再无条件拉起来：定位是不是在跑由「蓝牙有没有信号」决定
        if running { evaluate("定位模式切换") }
    }

    /// 车辆自己上锁后，是否允许自动再开一次（1.55）。
    ///
    /// 关掉它 = 车自己锁上之后一律不自动开，只能拉门或点 App。
    /// 这是「站车边一直锁车开锁反复」的物理保险：环上少一环，就环不起来。
    func setSelfUnlock(_ on: Bool) {
        store.selfUnlockOn = on
        selfUnlockOn = on
        log(on
            ? "▶ 自锁后自动开：开（等 \(Int(selfUnlockSec)) 秒，每次到访一次）"
            : "▶ 自锁后自动开：关（车自己锁上后不再自动开，需拉门或点按钮）")
        if running { evaluate("自锁自动开开关") }
    }

    /// 自锁后等多久才判要不要开（1.55，1~10 秒）
    func setSelfUnlockSec(_ v: Double) {
        let s = max(1, min(10, Int(v.rounded())))
        store.selfUnlockSec = s
        selfUnlockSec = Double(s)
        log("· 自锁后等待改为 \(s) 秒")
    }

    // 1.50：`setGeoEnabled(_:)` 已删除。原来那个「走远锁车」开关唯一的作用
    // 就是允许定位参与锁车判定，现在这条路径整条拿掉了（见 Store.geoOn）。

    // MARK: 一键启动 / 熄火

    func startEngine() { engine(start: true) }
    func stopEngine() { engine(start: false) }

    /// 走网络，不需要蓝牙在附近。实车抓包：303120 启动、303125 熄火。
    private func engine(start: Bool) {
        // 启动 / 熄火只有网络这一条路。仅蓝牙模式下拒绝，
        // 而不是「偷偷发一条」—— 那正是用户选纯蓝牙时要避开的东西。
        if store.chMode == Logic.MODE_BLE {
            log("· 仅蓝牙模式：\(start ? "一键启动" : "熄火")只能走网络，已禁用")
            noteEngineResult("✗ 仅蓝牙模式不支持\(start ? "启动" : "熄火")")
            return
        }
        guard !acting else {
            log("⚠︎ 上一条指令还在执行")
            return
        }
        log("▶ \(start ? "一键启动" : "熄火")")
        engineCmdAt = CarAPI.nowMs()
        acting = true
        engineBusy = start ? "start" : "stop"
        ensureSession { ok in
            guard ok else {
                self.acting = false
                self.engineBusy = ""
                self.log("✗ 无有效会话，网络通道不可用")
                self.noteEngineResult("✗ 未登录")
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let r = start ? (try self.api.startEngine()) : (try self.api.stopEngine())
                    DispatchQueue.main.async {
                        guard r.ok else {
                            self.acting = false
                            self.engineBusy = ""
                            self.log("✗ \(start ? "启动" : "熄火")失败 \(r.code) \(r.msg)")
                            self.noteEngineResult("✗ \(start ? "启动" : "熄火")失败 \(r.code)")
                            return
                        }
                        // 1.46：`status=S / 操作成功` 只是「服务端受理了」。
                        // 以前到这一步就报「启动成功」，可车机压根没动 —— 空 body
                        // 就是这样：回包漂亮、车不动。所以现在必须再看 vst。
                        self.log("· 已受理（" + (r.code.isEmpty ? "S" : r.code) + "），等车机执行…")
                        self.noteEngineResult(start ? "已下发，等启动…" : "已下发，等熄火…")
                        self.confirmEngine(start: start, left: 11)
                    }
                } catch {
                    DispatchQueue.main.async {
                        self.acting = false
                        self.engineBusy = ""
                        self.log("✗ 网络异常 \(error.localizedDescription)")
                        self.noteEngineResult("✗ 网络异常")
                    }
                }
            }
        }
    }

    /// 启动 / 熄火下完之后盯 `vst`，看到 ACC / 启动（READY）位真的变了才算成功。
    ///
    /// 实测延迟：熄火 10 秒内、启动 12 秒内（车机通电时每 46 秒上报一次，
    /// 指令是即时走通道的，不用等整轮上报）。所以每 3 秒读一次、最多 30 秒足够。
    private func confirmEngine(start: Bool, left: Int) {
        refreshStatus { c in
            if let c = c {
                let done = start ? c.eng : (!c.eng && !c.acc)
                if done {
                    self.acting = false
                    self.engineBusy = ""
                    self.log("✓ \(start ? "启动" : "熄火")成功（vst=" + c.vst + "）")
                    self.noteEngineResult(start ? "✓ 启动成功" : "✓ 熄火成功")
                    // 2.25：启动/熄火成功后立即触发一次判定，让自动开锁/锁车逻辑
                    // 马上响应新的车辆状态（启动后禁止自动锁、熄火后恢复正常判定），
                    // 不用等下一次蓝牙帧/定时器。
                    self.evaluate("\(start ? "启动" : "熄火")成功")
                    return
                }
            }
            guard left > 1 else {
                self.acting = false
                self.engineBusy = ""
                self.log("✗ 指令受理了但车机没执行（30 秒内 vst 没变），"
                         + "先确认车在 P 档、手刹、车门关闭")
                self.noteEngineResult(start ? "✗ 30秒未启动，查P挡手刹" : "✗ 30秒未熄火，查车停稳")
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                self.confirmEngine(start: start, left: left - 1)
            }
        }
    }

    /// 写一条启动/熄火的结果（2.48：清空统一交给 lastResult 的 didSet，3 秒）。
    private func noteEngineResult(_ s: String) {
        lastResult = s
    }

    /// 蓝牙断开的那一刻。用户选的策略是「断开立刻锁」，但只对"本次到访确实开过锁"生效，
    /// 否则路过连一下断掉也会去锁别人的车。
    /// 蓝牙断开的那一刻。
    ///
    /// 1.25 起这里**不再直接锁车**。用户要的判据是「蓝牙断联 **且** 定位 100 米外」，
    /// 而刚断开时人往往就在车边：下车、开后备箱、走进旁边的便利店、进地库电梯口。
    /// 这几种情况下"断开即锁"，等于把车锁在车主手里，比不锁更烦。
    ///
    /// 现在它只做一件事：把判定往前推一拍，让 `decideAction` 去拉起定位。
    /// 门闸、冷却、行驶中这些检查都还在真正的 LOCK 分支里，一条没少。
    /// 连上即开（1.28）。
    ///
    /// 为什么要有它：原来的判定要同时满足「链路建立 → 读到读数 → 读数过门限 →
    /// 平滑值收敛」，每一步都吃掉几秒到几十秒，人站在车门前的体感就是 App 死了。
    /// 这一条把等待全部省掉：**不等读数、不等状态帧、不等平滑**。
    ///
    /// 代价得说清楚：蓝牙能穿墙。人在家里、车在楼下，只要链路挂着，一次重连就会
    /// 把车解开。所以留了 0.8 秒的止损 —— 连上后读到的第一个 RSSI 若弱于 -85
    /// （穿两层墙的量级），这一次不开。贴车门时几乎不可能低于 -85。
    private func unlockOnConnect() {
        guard running, store.autoUnlock, store.connectUnlock,
              store.chMode != Logic.MODE_NET else { return }
        guard CarAPI.nowMs() >= store.washUntil else { return }
        // 1.75/1.76：车辆已启动（READY）/ 行驶中不自动开锁（云端 moving 可能是旧值，用本地车况兜底）
        // 1.99：改为只拦真在行驶（drivingNow）；原地 READY（充电 / 等人）且本次锁上过的，
        // 回来重连要能自动开（2026-12-27 现场：启动着充电 → 走开自动锁 → 回来开不了）
        guard !acting, !ble.busy, !st.moving, !(car?.moving ?? false), !drivingNow else { return }
        guard !st.unlockedThisVisit else { return }
        // 已经知道车是开着的，就不要再发一条（幂等，但没必要）
        // 1.99：READY 原地设防位恒 0，只有 readyAutoLocked 才把它当「已锁」
        let readyLock = driveRunning && readyAutoLocked && !driveUnlocked
        if armedKnown, !armed, !readyLock { return }

        connectUnlockToken += 1
        let tk = connectUnlockToken
        let t0 = CarAPI.nowMs()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
            guard let self = self, self.connectUnlockToken == tk, self.ble.isConnected else { return }
            guard self.running, self.store.autoUnlock, self.store.connectUnlock else { return }
            guard !self.acting, !self.st.unlockedThisVisit else { return }
            // 1.78：这 0.8 秒里人可能已经点火启动 —— 重新确认，绝不往行驶中的车发开锁
            // 1.99：只拦真在行驶（drivingNow），原地 READY 不再取消
            guard !self.drivingNow, !self.st.moving, !(self.car?.moving ?? false) else {
                self.log("· 连上即开：车辆行驶中 → 取消这次自动开锁")
                return
            }
            let gotReading = self.lastRssiAt >= t0
            if gotReading, self.lastRssiValue < Logic.CONNECT_MIN_RSSI {
                self.log("· 连上即开：首个读数 \(self.lastRssiValue)dBm 弱于 \(Logic.CONNECT_MIN_RSSI) → 这次不开")
                return
            }
            // 1.56：自动锁车后 60 秒内又重连 —— 可能是刚走开几米、手机在远处
            // 又扫到车机，不能凭「连上」就抢着开（人还在走）。要求读出真实读数
            // 且已达到开锁门限，交给正常的信号判定；回到车门边信号达标后照常开。
            let sinceLock = CarAPI.nowMs() - self.lastLockAt
            if self.lastLockAt > 0, sinceLock < 60_000,
               !gotReading || self.lastRssiValue < self.store.cfg.thr {
                self.log("· 连上即开：刚锁车 \(sinceLock / 1000) 秒\(gotReading ? "、读数 \(self.lastRssiValue)dBm" : "")未达门限 → 等信号达标再判")
                return
            }
            // 先占住「本次到访已开过」，防止链路抖动时反复下发
            self.st.unlockedThisVisit = true
            self.geoSt.unlockedThisVisit = true
            self.log("▶ 连上即开：\(gotReading ? "\(self.lastRssiValue)dBm" : "还没读到 RSSI")，直接下发开锁")
            self.requestAction(unlock: true, auto: true)
        }
    }

    /// 开锁没成功 → 解除「本次到访已开过」。
    ///
    /// 1.28 起这个标记在「连上即开」时是**先占后发**的：占住是为了防抖动重发，
    /// 但如果这一笔根本没成功，人就被永久关在门外了（车锁着、判定还说「开过了」）。
    /// 所以失败要还回去，下一拍或下次连上还能再试。
    private func clearVisitOnUnlockFail() {
        st.unlockedThisVisit = false
        geoSt.unlockedThisVisit = false
        // 失败不是「用掉了额度」：还回去，下次自锁仍可自动放行一次
        st.flipUnlockUsed = false
        log("· 开锁未成功 → 解除本次到访限制，下次靠近或重连会再试")
    }

    /// 1.68：车机回 38（忙）后的自动重试。0.9 秒后再发一次；若期间状态已是目标值则直接收工。
    private func scheduleBusyRetry(unlock: Bool, manual: Bool, attempt: Int) {
        let want = unlock
        busy38Seq += 1
        let seq = busy38Seq
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) { [weak self] in
            guard let self = self else { return }
            guard self.busy38Seq == seq else { return }
            guard !self.acting, !self.raceActive, !self.ble.busy else { return }
            if self.armedKnown, self.armed == !want {
                self.log("· 重试前发现已经是「\(want ? "已解锁" : "已锁车")」→ 不再下发")
                self.busy38Retries = 0
                self.lastResult = "✓ 已经\(want ? "解锁" : "锁车")"
                Haptic.ok()
                return
            }
            if !manual, !self.running { self.busy38Retries = 0; return }
            self.log("▶ 重试\(want ? "开锁" : "锁车")（车机刚才正忙，第 \(attempt)/2 次）")
            self.requestAction(unlock: want, manual: manual)
        }
    }

    /// 1.68：自动发起连接前问一句 —— 连续超时后的冷却期内先不连。
    private func autoConnectAllowed(_ now: Int64) -> Bool {
        return now >= connectCoolUntil
    }

    /// 用户手动操作 / 开自动模式：连接退避从头算。
    private func resetConnectBackoff() {
        connectTimeoutStreak = 0
        connectCoolUntil = 0
        connectCoolToken += 1
    }

    /// 冷却结束后自动补一次重连，免得用户得再切一次前后台。
    private func scheduleConnectAfterCool() {
        let now = CarAPI.nowMs()
        guard connectCoolUntil > now else { return }
        connectCoolToken += 1
        let tk = connectCoolToken
        let wait = Double(connectCoolUntil - now) / 1000.0 + 0.3
        DispatchQueue.main.asyncAfter(deadline: .now() + wait) { [weak self] in
            guard let self = self, self.connectCoolToken == tk else { return }
            guard self.running, !self.ble.isConnected else { return }
            self.log("· 蓝牙连接冷却结束 → 再试一次")
            self.ble.ensureConnected()
            self.evaluate("冷却结束重连")
        }
    }

    private func handleLinkLost() {
        guard running else { return }
        log("· 蓝牙断开 → 离开满 \(store.cfg.awayMs / 1000) 秒才锁（1.50 起不再看距离）")
        evaluate("蓝牙断开")
        queryAfterLinkLost()
    }

    /// 蓝牙断开后：查一次真实状态，没锁就补一条锁车，锁完由 9 秒回查确认。
    ///
    /// 「双指令」在这里只能是「网络一条 + 重连后蓝牙状态帧补一条」——
    /// 连接已经断了，蓝牙指令没有物理通道可发，写「已经发了两条」是骗人的。
    /// 所以日志如实分开写：先发网络，蓝牙那一路等重连后的状态帧。
    ///
    /// 已锁就一个字都不发：`allowFarLock` 里的 `armedKnown && armed` 就是这道闸。
    private func queryAfterLinkLost() {
        let now = CarAPI.nowMs()
        // 链路抖动时断开/连上会来回好几次，15 秒内只跑一次
        if linkLostQueryAt > 0 && now - linkLostQueryAt < 15000 { return }
        linkLostQueryAt = now
        if store.chMode == Logic.MODE_BLE {
            log("· 仅蓝牙模式：断连后不查网络")
            return
        }
        log("▶ 蓝牙断开：发网络状态查询（蓝牙这一路等重连后由状态帧补）")
        refreshStatus { [weak self] c in
            guard let self = self else { return }
            guard let c = c, c.reportedAt > 0 else {
                self.log("⚠ 断连后状态查询失败，本轮不判断锁车")
                return
            }
            if c.armed {
                self.log("· 断连查询：车已锁着，不重复下发锁车")
                return
            }
            let t = CarAPI.nowMs()
            guard Logic.allowFarLock(armedKnown: self.armedKnown, armed: self.armed,
                                     lockedThisVisit: self.lockedForThisVisit,
                                     now: t, lastLockAt: self.lastLockAt,
                                     cooldownMs: self.store.cfg.lockCooldownMs) else {
                self.log("· 断连查询：车未锁，但闸门拦住（本次已锁过 / 冷却中）→ 不重复")
                return
            }
            guard !self.acting else {
                self.log("· 断连查询：车未锁，但有一条指令还在飞 → 交给它")
                return
            }
            self.log("▶ 断连查询：车未锁 → 自动补一条锁车")
            self.requestAction(unlock: false, auto: true)
        }
    }

    /// 状态卡上那行「现在走的是哪条路」。
    ///
    /// 这一版省电有没有真生效，用户看一眼这里就有答案，不用去猜：
    /// 显示「蓝牙优先」时定位一定是停的，显示「定位兜底」时才有 GPS。
    private func updatePowerText() {
        let text: String
        if !running {
            text = ""
        } else if loc.running {
            text = "蓝牙优先 · 离开满 \(store.cfg.awayMs / 1000) 秒自动锁"
        } else {
            text = "蓝牙优先 · 已连车机，不取 GPS"
        }
        if text != powerText { powerText = text }
    }

    // MARK: 动作

    /// 手动按钮：**点了就发** —— 不等待、不挡连点，智能模式下蓝牙 + 网络同时发。
    ///
    /// 1.58 用户要求：「手动点击开锁就直接发送开锁指令，不需要等待，而且是双通道同时发」。
    ///   - 去掉 1.52 的「3 秒内同向连点忽略」：开锁 / 锁车都是幂等指令，重复发无副作用，
    ///     挡住第二次点击只会让人以为按钮没反应；
    ///   - 上一条是自动指令（且没占着蓝牙）→ 直接放弃它，立刻发手动，不让用户等自动那一笔；
    ///   - 上一条也是手动 / 蓝牙正忙 → 物理上蓝牙写帧是互斥的，只能排一笔，当前结束立刻补发。
    func manual(unlock: Bool) {
        let now = CarAPI.nowMs()
        let name = unlock ? "开锁" : "锁车"
        // 用户手动点 = 现在就要用：清掉连接冷却与 38 重试计数
        resetConnectBackoff()
        busy38Retries = 0
        busy38Seq += 1

        // 1.68：自动刚把车开/锁好（5 秒内），用户又点了同一个方向 →
        // 车机正忙会回 38，界面变成红字「两条通道都没成功」。这里直接按已达成处理。
        // 1.72：启动/行驶中车机设防位恒为 0，不能用它去重 —— 手动点了就照发。
        if armedKnown, armed == !unlock, !driveRunning {
            let cmdAt = unlock ? lastUnlockAt : lastLockAt
            let dt = now - cmdAt
            if cmdAt > 0 && dt >= 0 && dt < 5000 {
                log("· 手动\(name)：\(dt)ms 前刚成功执行过一次 → 已是目标状态，不重复下发")
                lastResult = "✓ 已经\(unlock ? "解锁" : "锁车")"
                // 1.74/1.75：这一段只在非行驶态进入，不能动 driveUnlocked
                // （停车时的开锁不代表行驶中也未锁）
                Haptic.ok()
                return
            }
        }

        if acting {
            if !pendingManual && !ble.busy {
                log("· 手动\(name)：放弃上一条自动指令，立刻发")
                cancelAutoForManual()
            } else {
                if let q = manualQueued, now - manualQueuedAt < 8000 {
                    log("· 手动\(name)：已经排着一笔\(q ? "开锁" : "锁车")，这次点击忽略")
                    lastResult = "队列里已有，马上发"
                    return
                }
                manualQueued = unlock
                manualQueuedAt = now
                log("· 手动\(name)：上一条还在执行 → 排队，等它结束立刻发")
                lastResult = "等上一条完成"
                return
            }
        }

        manualSameAt = now
        manualSameUnlock = unlock
        log("▶ 手动\(name)")
        requestAction(unlock: unlock, manual: true)
    }

    /// 1.58：手动点击优先于自动指令。只在蓝牙没占着时调用（占着时蓝牙写帧无法打断）：
    /// 竞速作废（raceId 自增让迟到回执全部失效）、网络请求结果丢弃、解除互斥。
    private func cancelAutoForManual() {
        if raceActive {
            raceActive = false
            raceId += 1
            raceBlePending = false
            raceArrived = 0
        }
        netReqLive = 0
        manualQueued = nil
        acting = false
        actingDir = 0
    }

    /// 一笔指令真正结束（成功或失败）都从这里收尾：解除互斥、按需补发排队的那一下。
    ///
    /// 1.53 新增。原来 14 个地方各写一句 `acting = false`，排队的手动操作
    /// 没有任何一处会被捡起来 —— 所以统一收口。
    private func endAction() {
        acting = false
        actingDir = 0
        guard let q = manualQueued else { return }
        manualQueued = nil
        // 给界面一拍把「开锁中…」收回去，再发下一条；否则同一个渲染周期里
        // 刚变回「开锁」又立刻变「开锁中…」，看着像抖了一下。
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
            guard let self = self, !self.acting else { return }
            self.log("▶ 补发排队的手动\(q ? "开锁" : "锁车")")
            self.manualSameAt = CarAPI.nowMs()
            self.manualSameUnlock = q
            self.pendingManual = true
            self.requestAction(unlock: q, manual: true)
        }
    }

    /// 这一笔没成功：立刻解禁同向去重，让用户能马上再点一次。
    ///
    /// 1.52 只在点击时记时刻、失败也不清，于是「点了没开 → 再点 → 提示还要等 2 秒」
    /// 连成一片，体验上就是卡。成功时不调用，保留 3 秒防连点。
    private func clearManualDedupe() {
        manualSameAt = 0
        manualSameUnlock = false
    }

    /// 通知栏「手动锁车」按下来的入口。
    /// 1.53：改走 `manual`，这样也能享受「执行中排队 / 失败可立刻再点」，
    /// 而不是像以前那样撞上 `guard !acting` 就被静默丢掉。
    func manualLockNow() {
        log("▶ 通知栏手动锁车")
        manual(unlock: false)
    }

    /// 纯网络按钮
    func netOnly(unlock: Bool) {
        // 仅蓝牙模式：这是 UI 之外的第二道闸。按钮已经置灰，这里再挡一次，
        // 免得将来改界面时又把「一条网络指令都不发」破了。
        if store.chMode == Logic.MODE_BLE {
            log("· 仅蓝牙模式：网络指令已禁用（要发请先切到「智能」或「仅网络」）")
            lastResult = "仅蓝牙已禁网"
            return
        }
        log("▶ 网络\(unlock ? "开锁" : "锁车")")
        resetConnectBackoff()
        // 1.53：这两条以前完全没有互斥，`acting` 为真时点一下会把状态整个覆盖，
        // 两条指令同时在飞，谁回来算谁的 —— 观感是「乱」。
        guard !acting else {
            lastResult = "正在执行，稍候"
            log("· 网络\(unlock ? "开锁" : "锁车")：上一条还在执行 → 忽略")
            return
        }
        pendingUnlock = unlock
        pendingChannel = Logic.CH_NET
        pendingManual = true
        acting = true
        actingDir = unlock ? 1 : 2
        actionT0 = CarAPI.nowMs()
        // 1.81：和 requestAction 一样记住「发起那一刻是不是在行驶中」。
        // 以前这里不写，markDone 会沿用上一笔的旧值：行驶中点「网络开锁」成功
        // 仍显示已锁车；停车时点也可能被旧 true 误记成行驶中未锁。
        actionDriveAtStart = driveRunning
        fallbackRound = 0
        busy38Seq += 1
        netPendAt = 0
        netPendRounds = 0
        netPerform(unlock: unlock)
    }

    /// - Parameters:
    ///   - auto: 系统自动触发（可重试、成功要通知）
    ///   - manual: 用户手动点的（失败不重试）
    private func requestAction(unlock: Bool, auto: Bool = false, manual: Bool = false) {
        // 1.78：自动开锁（连上即开 / 自锁后再开 / 靠近判定）在**行驶中**一律不发。
        // 1.99：判定从「已启动」收窄为「行驶中」—— 原地 READY（充电、等人，车速 0）
        // 走的是上面 readyAutoLocked 的白名单，不再一刀切；真在开（drivingNow）仍硬拦。
        // 冷启动状态还没到时仍会发出、车在行驶中被自动解开的那条老问题由 drivingNow 兜住。
        if auto, unlock, drivingNow {
            log("· 车辆行驶中 → 跳过自动开锁")
            return
        }
        // 1.81：兜底 —— 离开判定 / 断连查询 / 到点重试这些自动锁车，行驶中一律不发
        if auto, !unlock, drivingNow {
            let t = CarAPI.nowMs()
            if t - driveLockSkipAt > 60_000 {
                driveLockSkipAt = t
                log("· 车辆行驶中 → 跳过自动锁车")
            }
            return
        }
        busy38Seq += 1
        guard !acting else {
            // 2.25：自动路径（连上即开 / 靠近判定 / 断连补锁）撞上正在执行的指令是
            // 正常互斥，不是错误 —— 另一条路径已经在下发同一条了。只记一条平和日志，
            // 别用「⚠︎」吓用户。手动点按钮才会真的想提醒「上一条没完」。
            if manual {
                log("⚠︎ 上一条指令还在执行")
            } else {
                log("· 已有指令在执行，跳过本次自动\(unlock ? "开锁" : "锁车")")
            }
            return
        }
        pendingManual = manual
        fallbackRound = 0
        actionT0 = CarAPI.nowMs()
        // 1.78：按发起时刻记，完成回执再变状态也不影响归属
        actionDriveAtStart = driveRunning
        // 新的一条指令 = 新的确认周期：把上一笔的待确认和轮次一起清掉。
        // 不清的话，上一笔用剩的重发配额会被这一笔继承（甚至直接为负），
        // 结果就是「第一笔用完 4 轮之后，后面每一笔都不重发了」。
        netPendAt = 0
        netPendRounds = 0

        // 两条通道都够得着时并发下发 —— 这是「点了就开」和「点完站十秒」的区别
        if tryRace(unlock: unlock, auto: auto, manual: manual) {
            return
        }

        let cfg = store.cfg
        let rssiAge: Int64 = lastRssiAt > 0 ? CarAPI.nowMs() - lastRssiAt : -1
        // 1.26：通道由「指令通道模式」说了算。
        // 仅蓝牙 → 绝不偷偷走网络；仅网络 → 蓝牙只读状态，不下发。
        // 智能模式仍是老规矩：蓝牙够得着就走蓝牙，本地 0.2 秒完成。
        let mode = store.chMode
        // 1.53：蓝牙正忙（上一条还在写、或正在握手）时不要再排给它 ——
        // `BleCentral.perform` 撞上 busy 会立刻回「上一条指令还在执行」，
        // 这一笔就白费了（手动点上就是这么出现「点了马上失败」的）。
        // 智能模式下直接改走网络，1~3 秒也有结果；仅蓝牙模式仍然只能等。
        var ch: Int = Logic.pickCh(mode,
                                   unlock: unlock,
                                   hasTarget: ble.hasSavedTarget,
                                   connected: ble.isConnected,
                                   rssiAgeMs: rssiAge,
                                   rssi: lastRssiValue,
                                   cfg)
        if ch == Logic.CH_BLE, ble.busy, mode == Logic.MODE_SMART {
            log("蓝牙正忙 → 这一笔改走网络")
            ch = Logic.CH_NET
        }

        // 信号值只在「还在有效期内」时才有意义：-127 是没读到的哨兵值，
        // 67 秒前的 -90dBm 也不代表现在离车多远，直接打出来只会误导。
        let sigText: String
        if rssiAge < 0 || lastRssiValue <= -120 {
            sigText = "无信号记录"
        } else if rssiAge > cfg.bleReachMs {
            sigText = "\(lastRssiValue)dBm 已过期（\(rssiAge / 1000)s 前）"
        } else {
            sigText = "\(lastRssiValue)dBm（\(rssiAge / 1000)s 前）"
        }
        log("通道选择：\(Logic.channelName(ch)) · \(Logic.modeName(mode))模式（\(sigText)）")
        if ch == Logic.CH_NET && !signedIn {
            log("⚠︎ 当前未登录网络，网络通道可能被拒")
        }
        pendingUnlock = unlock
        pendingChannel = ch
        acting = true
        actingDir = unlock ? 1 : 2
        lastActionUnlock = unlock
        // 方向变了，上一条待核实就作废（Logic.verify 里也有同样的意图判断，这里是双保险）
        if unlock {
            bleLockPending = false
        } else {
            bleUnlockPending = false
        }

        if ch == Logic.CH_BLE {
            ble.perform(unlock: unlock)
        } else {
            netPerform(unlock: unlock)
        }
    }

    // MARK: - 双通道竞速（1.16）

    /// 竞速：蓝牙与网络**同时**下发，谁先回执算谁，另一条结果丢弃。
    ///
    /// 为什么不是「主备切换」：蓝牙本地 0.2~1 秒，网络 3~10 秒，主备永远是网络的 10 秒。
    /// 并发之后 P95 直接落在蓝牙那一侧，而网络那条本来也没有副作用 ——
    /// 锁车 / 开锁都是幂等指令，两条都成功等于同一条执行两次。
    ///
    /// **启动 / 熄火永远不走这里**：那两条不幂等，重复触发会伤启动机。
    ///
    /// - Returns: true 表示已按竞速发出，调用方不要再走单通道逻辑
    private func tryRace(unlock: Bool, auto: Bool, manual: Bool) -> Bool {
        // 仅蓝牙 / 仅网络是明确的单通道选择，不参与竞速 —— 由 requestAction
        // 的单通道路径下发。否则「仅蓝牙」点一下，网络那条还是会偷偷发出去。
        guard Logic.modeAllowsRace(store.chMode) else { return false }
        guard !raceActive, !ble.busy else { return false }
        let now = CarAPI.nowMs()
        // 1.58：手动点击 = 双通道同时发。不再看「双通道竞速」开关，也不再要求
        // 目标/连接/会话/RSSI 达标（那些是自动触发的防误发门控）。
        // 自动触发仍按原来的门控走：开关 + shouldRace。
        if !manual {
            guard auto || store.raceOn else { return false }
            let cfg = store.cfg
            let rssiAge: Int64 = lastRssiAt > 0 ? now - lastRssiAt : -1
            guard Logic.shouldRace(hasTarget: ble.hasSavedTarget,
                                   connected: ble.isConnected,
                                   rssiAgeMs: rssiAge,
                                   rssi: lastRssiValue,
                                   hasSession: signedIn,
                                   cfg) else { return false }
        }

        raceId += 1
        let id = raceId
        raceActive = true
        raceArrived = 0
        raceMsgs.removeAll()
        raceWinner = 0
        raceT0 = now
        raceUnlock = unlock
        raceAuto = auto
        raceBlePending = true
        pendingUnlock = unlock
        pendingChannel = Logic.CH_BLE
        pendingManual = manual
        lastActionUnlock = unlock
        acting = true
        // 1.57：竞速也要有方向，否则按钮不转圈（tryRace 以前只设了 acting）
        actingDir = unlock ? 1 : 2
        if unlock {
            bleLockPending = false
        } else {
            bleUnlockPending = false
        }

        log("双通道竞速：\(unlock ? "开锁" : "锁车")，蓝牙与网络同时下发（谁先回算谁）")
        ble.perform(unlock: unlock)
        netRaceSend(unlock: unlock, id: id)

        // 1.53：蓝牙那一路单独设判负时限，不再陪着等满 13 秒连接超时。
        //
        // 现场：蓝牙没连上时点「开锁」，以前要等 13 秒才判负，这 13 秒里按钮
        // 一直转圈 —— 这就是「手动开锁卡顿」最主要的一段。而网络那条通常
        // 1~3 秒就回来了，蓝牙根本不需要这么长的宽限。
        // 已连接 8 秒（握手 + 写帧够用），没连接 5 秒（连不上的，等 13 秒也连不上）。
        let bleDeadline: Double = ble.isConnected ? 8 : 5
        DispatchQueue.main.asyncAfter(deadline: .now() + bleDeadline) { [weak self] in
            guard let self = self, self.raceActive, self.raceId == id, self.raceBlePending else { return }
            self.raceBlePending = false
            self.raceArrive(id: id, ch: Logic.CH_BLE, ok: false,
                            msg: "\(Int(bleDeadline)) 秒内没有回执")
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + Double(raceDeadlineS)) { [weak self] in
            self?.raceTimeout(id)
        }
        return true
    }

    /// 竞速总时限（秒）。12 秒覆盖「蓝牙 8 秒 + 网络 3 秒」的最坏组合，
    /// 1.53 从 15 秒收紧：15 秒的转圈对操作者来说太长了。
    private let raceDeadlineS: Int64 = 12

    /// 竞速里的网络那一路：单独一条，不走 netPerform 的兜底逻辑
    private func netRaceSend(unlock: Bool, id: Int) {
        let now = CarAPI.nowMs()
        if lastNetAt > 0 && now - lastNetAt < netMinGapMs {
            // 1.53：以前这里**直接判负** —— 「4 秒内发过一次」就等于这一笔网络
            // 彻底不参与。蓝牙再一失败，整整一笔白费；统计里「失败」有相当
            // 一部分就是这么来的。
            // 现在延后到冷却结束再发，而且**不计入胜负**：蓝牙先到就算蓝牙赢，
            // 蓝牙没到就等这一条，总比两路都空着强。
            let waitMs = netMinGapMs - (now - lastNetAt)
            log("网络侧距上一条不足 \(netMinGapMs / 1000) 秒 → 延后 \(waitMs)ms 补发（不判负）")
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(Int(waitMs))) { [weak self] in
                guard let self = self, self.raceActive, self.raceId == id else { return }
                self.lastNetAt = CarAPI.nowMs()
                self.netRaceFire(unlock: unlock, id: id)
            }
            return
        }
        if !signedIn {
            // 会话过期：以前也是直接判负。现在先补一次登录（后台），登录回来再发，
            // 蓝牙那一路完全不受影响。
            log("网络侧会话已过期 → 自动重登后再发")
            ensureSession { ok in
                guard ok else {
                    self.raceArrive(id: id, ch: Logic.CH_NET, ok: false, msg: "未登录")
                    return
                }
                guard self.raceActive, self.raceId == id else { return }
                self.lastNetAt = CarAPI.nowMs()
                self.netRaceFire(unlock: unlock, id: id)
            }
            return
        }
        lastNetAt = now
        netRaceFire(unlock: unlock, id: id)
    }

    /// 竞速里真正发出那条网络指令。调用前调用方已确认这一轮还活着。
    private func netRaceFire(unlock: Bool, id: Int) {
        guard raceActive, raceId == id else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let r = unlock ? (try self.api.unlock()) : (try self.api.lock())
                DispatchQueue.main.async {
                    self.raceArrive(id: id, ch: Logic.CH_NET, ok: r.ok,
                                    msg: r.ok ? "已受理" : "失败 \(r.code)")
                }
            } catch {
                DispatchQueue.main.async {
                    self.raceArrive(id: id, ch: Logic.CH_NET, ok: false,
                                    msg: "异常 \(error.localizedDescription)")
                }
            }
        }
    }

    /// 某一路回来了。只有第一路的成功算数；两路都失败才算这一笔失败。
    private func raceArrive(id: Int, ch: Int, ok: Bool, msg: String) {
        guard id == raceId else { return }
        let ms = CarAPI.nowMs() - raceT0
        if !raceActive {
            // 胜负已定，迟到的那一路只记一笔，不做任何状态变更
            if ok { log("（\(Logic.channelName(ch)) 稍后也返回成功，已忽略）") }
            return
        }
        if ok {
            raceActive = false
            raceWinner = ch
            busy38Retries = 0
            log("✓ 先到：\(Logic.channelName(ch)) · \(fmtSec(ms))（另一条通道已丢弃）")
            applyRaceSuccess(unlock: raceUnlock, ch: ch, ms: ms, auto: raceAuto)
            return
        }
        raceArrived += 1
        raceMsgs.append(msg)
        log("这一路没成功（\(Logic.channelName(ch))：\(msg)），等另一路")
        if raceArrived >= 2 {
            raceActive = false
            endAction()
            // 1.53：失败立刻解禁同向去重，用户能马上再点一次
            clearManualDedupe()
            // 1.68：车机回 38 是「上一条指令还没执行完 / 正忙」，不是真的失败。
            // 多半是自动刚开完锁人又点了一下、或连续点了开锁又点锁车。
            // 等 0.9 秒再试（最多 2 次），期间不弹红字、不记失败。
            let wasBusy = raceMsgs.contains { $0.contains("车机返回 38") }
            if wasBusy && busy38Retries < 2 {
                busy38Retries += 1
                let attempt = busy38Retries
                let want = raceUnlock
                let man = !raceAuto
                log("· 车机正忙（返回 38）→ 0.9 秒后自动重试（第 \(attempt)/2 次）")
                lastResult = "车机正忙，正在重试"
                scheduleBusyRetry(unlock: want, manual: man, attempt: attempt)
                return
            }
            busy38Retries = 0
            Haptic.fail()
            log("✗ 两条通道都没成功（竞速）")
            if raceUnlock {
                Stats.unlockResult(ch: 0, ms: ms, ok: false, raced: true)
                Stats.noteFail("两路都失败（\(msg)）")
                lastResult = "✗ 开锁失败"
            } else {
                Stats.lockResult(ok: false)
                Stats.noteFail("两路都失败（\(msg)）")
                lastResult = "✗ 锁车失败"
                if raceAuto {
                    noteLockFailed("竞速两条通道都失败")
                } else {
                    Notify.shared.failTick()
                }
            }
            statsText = Stats.summary()
        }
    }

    private func raceTimeout(_ id: Int) {
        guard id == raceId, raceActive else { return }
        raceActive = false
        endAction()
        clearManualDedupe()
        Haptic.fail()
        let ms = CarAPI.nowMs() - raceT0
        log("✗ 竞速 \(raceDeadlineS) 秒内两条通道都没回执，这一笔放弃")
        Stats.noteFail("竞速 \(raceDeadlineS) 秒无回执")
        if raceUnlock {
            Stats.unlockResult(ch: 0, ms: ms, ok: false, raced: true)
        } else {
            Stats.lockResult(ok: false)
            if raceAuto { noteLockFailed("竞速超时") }
        }
        statsText = Stats.summary()
    }

    /// 竞速胜出后的状态落地。语义与 markDone 保持一致
    private func applyRaceSuccess(unlock: Bool, ch: Int, ms: Int64, auto: Bool) {
        endAction()
        Haptic.ok()
        let now = CarAPI.nowMs()
        armed = !unlock
        armedKnown = true
        // 1.74/1.78：同 markDone —— 按发起时刻归属，停车阶段自动开的锁不带进行驶态
        driveUnlocked = unlock ? actionDriveAtStart : false
        if unlock {
            lastUnlockAt = now
            busy38Retries = 0
            st.unlockedThisVisit = true
            st.visited = true
            // 1.68：开锁成功 = 人就在车边（哪怕当时 RSSI 没过门限，是「连上即开」开的）。
            // 不刷新 lastNearAt 的话，awayLong 可能已经成立，几秒后就把刚开的车又判「离开」锁上，
            // 再被「自锁后再开」打开 —— 站在车边看它锁了又开。开锁后至少重新计满 awayMs 才判离开。
            st.lastNearAt = now
            geoSt.lastNearAt = now
            st.awayTicks = 0
            beginUnlockWatch(now)
            // 开锁成功 = 新的一次到访开始，断开时允许再锁一次
            lockedForThisVisit = false
            readyAutoLocked = false
            if ch == Logic.CH_BLE {
                bleUnlockPending = true
                bleUnlockPendingAt = now
                unlockFallbackRounds = 0
            }
            Stats.unlockResult(ch: ch, ms: ms, ok: true, raced: true)
            if store.notifyEnabled { Notify.shared.unlockTick() }
            lastResult = "✓ 开锁成功"
        } else {
            lastLockAt = now
            st.visited = false
            // 1.56：自动锁车 = 这次到访结束（人已离开触发），把「本次已开过」清掉，
            // 回来时跟第一次靠近一样能自动开（连上即开 / 信号达标即开）。
            // 只有手动锁车才保留「本次到访已开过」的抑制 —— 那是站在车边按的锁，
            // 不能转手又被自动打开。
            //
            // 1.54 之前两者都置 true，结果是：下车买点东西（离开不足 30 秒就回来），
            // 车辆自动上锁后回来，`unlockedThisVisit` 还被 30 秒的 awayLong 卡着，
            // 连上即开被挡、门限路径也被挡，站在车边永远不开 —— 罚站。
            // 注意：这里是竞速路径，自动/手动看函数参数 auto（不是 markDone 里的
            // wasAutoLock —— 那是单通道路径的写法）。
            if auto {
                st.unlockedThisVisit = false
                st.flipUnlockUsed = false
                geoSt.unlockedThisVisit = false
                log("· 自动锁车完成 → 本次到访结束（回来重新靠近会自动开锁）")
            } else {
                st.unlockedThisVisit = true
                geoSt.unlockedThisVisit = true
            }
            // 不清的话，`Logic.decide` 的定时解除规则会把 flipAt 当成刚刚自锁，
            // 几秒后就把你刚锁上的车重新打开（1.51 之前是 20 秒后才犯）。
            st.flipAt = 0
            st.flipRssi = -127
            lockedForThisVisit = true
            // 1.99：READY 原地锁上的车，记一笔 —— 回来时按「已锁」允许自动开锁
            if driveRunning && !drivingNow { readyAutoLocked = true }
            autoLockFails = 0
            autoLockRetryAt = 0
            Notify.shared.clearLockFailed()
            if ch == Logic.CH_BLE {
                bleLockPending = true
                bleLockPendingAt = now
                lockFallbackRounds = 0
            }
            Stats.lockResult(ok: true)
            if auto && store.notifyEnabled {
                let d = notifyDistText()
                Notify.shared.autoLocked(distText: d)
                log("· 已发通知：已自动锁车" + (d.isEmpty ? "" : " · \(d)"))
            }
            lastResult = "✓ 锁车成功"
        }
        statsText = Stats.summary()
        // 9 秒后回查一次，确认车机真的锁上了。
        // 1.27：仅蓝牙模式跳过 —— 这一步是最容易被忽略的「偷偷联网」，
        // 锁车本身走本地蓝牙，用户以为一条请求都没发，其实这里补了一条。
        DispatchQueue.main.asyncAfter(deadline: .now() + 9) { [weak self] in
            guard let self = self else { return }
            guard self.store.chMode != Logic.MODE_BLE else {
                self.log("· 仅蓝牙模式：跳过锁车后的状态回查")
                return
            }
            self.refreshStatus()
        }
    }

    /// 通知里的距离文案：精度差就不报数，别让「距车 480 米」误导人
    private func notifyDistText() -> String {
        let d = geoSt.dist
        if !d.isNaN, loc.acc > 0, loc.acc <= 60 {
            return "距车 \(Int(d.rounded())) 米"
        }
        return ""
    }

    private func fmtSec(_ ms: Int64) -> String {
        return String(format: "%.1f 秒", Double(ms) / 1000.0)
    }

    // MARK: - 洗车 / 代客模式、开关

    /// 洗车、代客泊车时车辆会频繁移动，自动判定只会反复开锁关锁。
    /// 一键暂停 30 分钟，到点自动恢复。
    /// - Parameter minutes: 0 表示立刻结束
    func setWash(minutes: Int) {
        let until = minutes <= 0 ? 0 : CarAPI.nowMs() + Int64(minutes) * 60_000
        store.washUntil = until
        washText = minutes <= 0 ? "" : "洗车模式 · 剩余 \(minutes) 分钟"
        log(minutes <= 0
            ? "洗车 / 代客模式：已结束，恢复自动判定"
            : "洗车 / 代客模式：开启 \(minutes) 分钟，期间不自动开锁 / 锁车")
        evaluate("洗车模式")
    }

    func setRace(_ on: Bool) {
        store.raceOn = on
        raceEnabled = on
        log(on ? "双通道竞速：已开启" : "双通道竞速：已关闭（回到单通道优先逻辑）")
    }

    /// 连上即开（1.28）。关掉之后回到「RSSI 过门限才开」的老口径。
    func setConnectUnlock(_ on: Bool) {
        store.connectUnlock = on
        connectUnlockEnabled = on
        log(on
            ? "连上即开：已开启（蓝牙一建立连接就下发开锁，不再等信号）"
            : "连上即开：已关闭（回到 RSSI 门限判定，信号达标才开）")
    }

    /// 切换指令通道模式（1.26）。
    ///
    /// 改完立刻重判一次：用户在车边发现「纯蓝牙更稳」时切过去，应该下一秒就生效，
    /// 而不是等他走开再回来。切到「仅蓝牙」时顺便把正在跑的定位停掉 ——
    /// 定位的用途只有「网络兜底 / 走远锁车」，纯蓝牙模式下它只会白耗电。
    func setChMode(_ m: Int) {
        let v = (m == Logic.MODE_BLE || m == Logic.MODE_NET) ? m : Logic.MODE_SMART
        store.chMode = v
        chMode = v
        switch v {
        case Logic.MODE_BLE:
            log("指令通道：仅蓝牙（不再发送任何网络指令）")
            stopGeoForBle()
        case Logic.MODE_NET:
            log("指令通道：仅网络（蓝牙只读车锁与门位状态）")
        default:
            log("指令通道：智能（蓝牙优先，够不着转网络）")
        }
        if running { evaluate("通道模式切换") }
    }

    func setDoorGuard(_ on: Bool) {
        store.putFlag(StoreKey.doorGuard, on)
        doorGuardEnabled = on
        log(on ? "门位保护：已开启（有门开着就不自动落锁）" : "门位保护：已关闭（不看门位，到点就锁）")
    }

    func setFence(_ on: Bool) {
        store.fenceOn = on
        fenceEnabled = on
        log(on ? "围栏降耗：已开启（离车 300 米外只用粗定位）" : "围栏降耗：已关闭（一直用精细定位）")
        evaluate("围栏开关")
    }

    func setNotify(_ on: Bool) {
        store.notifyEnabled = on
        notifyEnabled = on
        if on { Notify.shared.setup() }
        log(on ? "通知与震动：已开启" : "通知与震动：已关闭")
    }

    func resetStats() {
        Stats.reset()
        statsText = Stats.summary()
        log("已清空开锁统计")
    }

    func refreshStats() {
        statsText = Stats.summary()
    }

    /// 服务端对同一账号的连续控制有频率限制：实测「锁车成功后 2 秒再开锁」直接回
    /// `TE2026 操作过快`，指令白丢一条。本地先等够 4 秒再发，别让用户看到莫名其妙的失败。
    private let netMinGapMs: Int64 = 4000
    private var lastNetAt: Int64 = 0
    /// TE2026 只自动重试一次，避免撞上限频时死循环
    private var netRetried = false
    /// 1.57：网络请求序号。超时收尾后把 `netReqLive` 清 0，之后迟到的
    /// 同步 socket 返回（可能几十秒后才回来）一律按「这一笔已经收了」丢弃。
    private var netReqSeq = 0
    private var netReqLive = 0
    /// 网络一笔最多等多久。单通道（非竞速）时按钮转圈完全跟着它走：
    /// `api.unlock()/lock()` 是同步 socket，连接 12 秒 + 每段 recv 40 秒；
    /// 服务端要把控制指令挂起等车机回执，车机休眠时一直不回 ——
    /// 以前这里没有总时限，转圈能挂 40 秒甚至更久，这就是「一直转圈」的来源。
    private let netWaitMaxS: Double = 12

    private func netPerform(unlock: Bool) {
        let now = CarAPI.nowMs()
        if lastNetAt > 0 && now - lastNetAt < netMinGapMs {
            let waitMs = netMinGapMs - (now - lastNetAt)
            let waitS = (waitMs + 999) / 1000
            log("⚠︎ 距上一条网络指令不足 \(netMinGapMs / 1000)s，等 \(waitS)s 再发（服务端限频）")
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(Int(waitMs))) { [weak self] in
                self?.netPerform(unlock: unlock)
            }
            return
        }
        lastNetAt = now
        netReqSeq += 1
        let rid = netReqSeq
        netReqLive = rid
        // 1.57：总时限兜底。到点无论请求是否还挂着都先收尾转圈，让按钮能再点；
        // 迟到结果不落状态（下面每个回调入口都先校验 netReqLive == rid）。
        DispatchQueue.main.asyncAfter(deadline: .now() + netWaitMaxS) { [weak self] in
            guard let self = self, self.netReqLive == rid else { return }
            self.netReqLive = 0
            self.endAction()
            self.clearManualDedupe()
            Haptic.fail()
            self.log("✗ 网络\(unlock ? "开锁" : "锁车") \(Int(self.netWaitMaxS)) 秒仍无回执 → 这一笔先收尾（迟到结果不再采纳）")
            Stats.noteFail("网络 \(Int(self.netWaitMaxS))s 无回执")
            self.lastResult = "✗ 网络无回执"
            self.afterNetFail(unlock: unlock, why: "网络超时")
        }
        ensureSession { ok in
            guard self.netReqLive == rid else { return }
            guard ok else {
                self.netReqLive = 0
                self.endAction()
                self.clearManualDedupe()
                Haptic.fail()
                self.log("✗ 无有效会话，网络通道不可用")
                self.lastResult = "✗ 未登录"
                self.afterNetFail(unlock: unlock, why: "无有效会话")
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let r = unlock ? (try self.api.unlock()) : (try self.api.lock())
                    DispatchQueue.main.async {
                        guard self.netReqLive == rid else {
                            self.log("（网络\(unlock ? "开锁" : "锁车")迟到回执：\(r.ok ? "成功" : "失败 \(r.code)")，这一笔已收尾，忽略）")
                            return
                        }
                        if r.ok {
                            self.netReqLive = 0
                            self.endAction()
                            Haptic.ok()
                            self.netRetried = false
                            self.markDone(unlock: unlock, channel: Logic.CH_NET)
                            self.log("✓ 网络\(unlock ? "开锁" : "锁车")成功")
                            self.lastResult = "✓ 网络\(unlock ? "开锁" : "锁车")成功"
                        } else if (r.code == "TE2026" || r.msg.contains("过快")) && !self.netRetried {
                            self.netRetried = true
                            self.lastNetAt = 0     // 重试不再受本地冷却挡
                            // 这一笔交棒给重试，先撤掉自己的超时器
                            self.netReqLive = 0
                            self.log("✗ 网络失败 \(r.code) \(r.msg) → 3 秒后自动重试一次")
                            DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                                self?.netPerform(unlock: unlock)
                            }
                        } else {
                            self.netReqLive = 0
                            self.endAction()
                            self.clearManualDedupe()
                            Haptic.fail()
                            self.netRetried = false
                            self.log("✗ 网络失败 \(r.code) \(r.msg)")
                            Stats.noteFail("网络 \(r.code)")
                            self.lastResult = "✗ 网络失败"
                            self.afterNetFail(unlock: unlock, why: "网络 \(r.code)")
                        }
                    }
                } catch {
                    DispatchQueue.main.async {
                        guard self.netReqLive == rid else {
                            self.log("（网络\(unlock ? "开锁" : "锁车")迟到异常：\(error.localizedDescription)，这一笔已收尾，忽略）")
                            return
                        }
                        self.netReqLive = 0
                        self.endAction()
                        self.clearManualDedupe()
                        Haptic.fail()
                        self.netRetried = false
                        self.log("✗ 网络异常 \(error.localizedDescription)")
                        Stats.noteFail("网络异常")
                        self.lastResult = "✗ 网络异常"
                        self.afterNetFail(unlock: unlock, why: "网络异常")
                    }
                }
            }
        }
    }

    /// 网络通道没成 → 如果蓝牙还够得着，换蓝牙再试一次；否则收尾。
    /// 两个通道互转最多一轮（`fallbackRound`），否则两边都失败时会互相弹个没完。
    private func afterNetFail(unlock: Bool, why: String) {
        if fallbackRound < 1, ble.hasSavedTarget, ble.isConnected {
            fallbackRound += 1
            log("网络没成功（\(why)），改用蓝牙再试")
            pendingChannel = Logic.CH_BLE
            acting = true
            actingDir = unlock ? 1 : 2
            ble.perform(unlock: unlock)
            return
        }
        endAction()
        clearManualDedupe()
        Haptic.fail()
        if !unlock { noteLockFailed(why) }
    }

    /// 自动锁车没成 → 60 秒后再判一次，最多 3 次。
    ///
    /// 60 秒是对齐 `Logic` 里的锁车冷却：比它更早重试会被冷却直接挡掉，白跑一趟。
    /// 手动点的动作不重试——用户自己看得见失败，再自动补一次反而像在抢方向盘。
    private func noteLockFailed(_ why: String) {
        guard running, !pendingManual, store.cfg.autoLock, !armed else { return }
        if autoLockFails >= 3 {
            autoLockRetryAt = 0
            log("✗ 自动锁车连续失败，先停手，请手动锁一次")
            // 这是唯一需要人当场介入的情形：强提醒 + 通知栏「手动锁车」
            if store.notifyEnabled {
                Notify.shared.lockFailed(why: why)
                log("· 已发强提醒（通知上可直接手动锁车）")
            }
            return
        }
        autoLockFails += 1
        autoLockRetryAt = CarAPI.nowMs() + 60_000
        log("自动锁车没成功（\(why)），60 秒后重试（第 \(autoLockFails)/3 次）")
    }

    private func markDone(unlock: Bool, channel: Int) {
        let now = CarAPI.nowMs()
        // 1.74/1.78：只有「启动 / 行驶阶段里发起并成功」的开锁才记成行驶中未锁。
        // 用发起时刻 actionDriveAtStart 而不是完成时刻 driveRunning：
        // 停车时「连上即开」刚发出、人同时点火，回执回来时车已启动，以前会被误记。
        driveUnlocked = unlock ? actionDriveAtStart : false
        let wasAutoLock = !pendingManual && !unlock
        let elapsed = actionT0 > 0 ? now - actionT0 : 0
        lastActionUnlock = unlock
        if unlock {
            lastUnlockAt = now
            busy38Retries = 0
            st.unlockedThisVisit = true
            st.visited = true
            // 1.68：同 applyRaceSuccess —— 开锁成功即视作「此刻在车边」，重新计离开时间
            st.lastNearAt = now
            geoSt.lastNearAt = now
            st.awayTicks = 0
            beginUnlockWatch(now)
            // 开锁成功 = 新的一次到访开始，断开时允许再锁一次
            lockedForThisVisit = false
            readyAutoLocked = false
            if channel == Logic.CH_BLE {
                // 回执只代表"车机收到了"，车锁有没有真的弹开要看状态帧
                bleUnlockPending = true
                bleUnlockPendingAt = now
                unlockFallbackRounds = 0
            }
            Stats.unlockResult(ch: channel, ms: elapsed, ok: true, raced: false)
            if store.notifyEnabled { Notify.shared.unlockTick() }
        } else {
            lastLockAt = now
            st.visited = false
            // 1.56：自动锁车 = 这次到访结束（人已离开触发），把「本次已开过」清掉，
            // 回来时和第一次靠近一样直接能自动开；只有手动锁车（站在车边按的锁）
            // 才保留抑制，避免刚锁上的车又被自动打开。
            // 1.54 之前两种都置 true，配上 30 秒才重置的 awayLong：下车买点东西
            // 回来不足 30 秒时，连上即开和门限路径全被挡住，站车边一直不开。
            if wasAutoLock {
                st.unlockedThisVisit = false
                st.flipUnlockUsed = false
                geoSt.unlockedThisVisit = false
                log("· 自动锁车完成 → 本次到访结束（回来重新靠近会自动开锁）")
            } else {
                st.unlockedThisVisit = true
                geoSt.unlockedThisVisit = true
            }
            // 1.52：同上，主动锁车要清掉「自锁时间戳」，否则定时解除规则
            // 会把这次锁车当成车自己刚锁的，下一帧就把车打开。
            st.flipAt = 0
            st.flipRssi = -127
            lockedForThisVisit = true
            // 1.99：同上 —— READY 原地锁上，回来允许自动开
            if driveRunning && !drivingNow { readyAutoLocked = true }
            if channel == Logic.CH_BLE {
                // 回执 ≠ 车真的锁了（实测状态帧 2.6 秒后才翻），留个待核实标记
                bleLockPending = true
                bleLockPendingAt = now
                lockFallbackRounds = 0
                // 只有蓝牙回执能当作"这次锁车在推进中"，网络那条要等状态帧，
                // 所以重试计数只在蓝牙路径上清
                autoLockFails = 0
                autoLockRetryAt = 0
            }
            Stats.lockResult(ok: true)
            Notify.shared.clearLockFailed()
            // 网络"已受理"不能拿来当"已锁车"报喜，通知要等状态帧确认后再发（见 checkVerify）
            if channel == Logic.CH_BLE, wasAutoLock, store.notifyEnabled {
                let d = notifyDistText()
                Notify.shared.autoLocked(distText: d)
                log("· 已发通知：已自动锁车" + (d.isEmpty ? "" : " · \(d)"))
            }
        }
        statsText = Stats.summary()
        // ── 网络通道不再「受理即成功」（1.22）──
        // 平台回 ok 只说明云平台收下了指令：车机离线、指令排队、门没关严被拒绝，
        // 都会走这条路，而状态帧纹丝不动。以前这里直接把 armed 改掉，
        // 界面就报「已锁车」，自动锁车也不再重判、重试链被清空 ——
        // 假锁车一直挂到下次连上蓝牙为止。现在只登记待确认，锁态由状态帧说了算。
        if channel == Logic.CH_NET {
            netPendAt = now
            netPendUnlock = unlock
            netPendAuto = wasAutoLock
            // `netPendRounds` 刻意不在这里清零：重发一条指令也会走到这里，
            // 清零的话轮次永远回到 0，"重发上限"就不存在了，会一直刷服务端。
            // 新指令的清零在 `requestAction` 开头。
            netUnconfirmed = false
            lastResult = "已发出，等车机确认"
            whyText = "已发指令，等确认"
            log("网络\(unlock ? "开锁" : "锁车")已受理 → 等状态帧确认（不预先改写锁态）")
            // 走网络时蓝牙通常已经断了，收不到状态帧，只能靠主动查。
            // 这里排一次"到点再看一眼"，否则没有任何事件会驱动 evaluate，
            // 重发那一轮根本不会被触发。
            DispatchQueue.main.asyncAfter(deadline: .now() + 21) { [weak self] in
                guard let self = self, self.netPendAt > 0 else { return }
                self.evaluate("等待车机确认")
            }
        }
    }

    /// 蓝牙回执后的二次核实。每次 armed 变化、以及每一拍都跑一遍。
    ///
    /// 注意这里有个「静默期」：刚拿到回执时车锁还没动（实测状态帧 2.5~3 秒后才翻），
    /// 此刻立刻核实必然得出「不符合预期」，会立刻触发一次网络补发 = 每条指令都发两遍。
    /// 所以回执后 6 秒内不核实（车机 3 秒一帧，6 秒足够看到两帧）。
    private let verifySettleMs: Int64 = 6000

    private func checkVerify(now: Int64) {
        if bleLockPending {
            let age = now - bleLockPendingAt
            if age >= verifySettleMs {
                let v = Logic.verify(expectArmed: true, armedNow: armed,
                                     ageMs: age,
                                     lastWasUnlock: lastActionUnlock,
                                     rounds: lockFallbackRounds)
                if v == Logic.V_CONFIRMED {
                    bleLockPending = false
                    lockFallbackRounds = 0
                    log("✓ 状态核实：已锁车")
                } else if v == Logic.V_FALLBACK {
                    // 只有真的把补发指令发出去，才清掉待核实；否则下一拍还能重试
                    if dispatchFallback(unlock: false) {
                        lockFallbackRounds += 1
                        bleLockPending = false
                        log("蓝牙回执成功，但车机仍报未锁 → 改用网络补锁")
                    }
                } else if v == Logic.V_EXPIRE {
                    bleLockPending = false
                    log("锁车核实超时或已被后续操作覆盖，不再补发")
                }
            }
        }

        if bleUnlockPending {
            let age = now - bleUnlockPendingAt
            if age >= verifySettleMs {
                let v = Logic.verify(expectArmed: false, armedNow: armed,
                                     ageMs: age,
                                     lastWasUnlock: lastActionUnlock,
                                     rounds: unlockFallbackRounds)
                if v == Logic.V_CONFIRMED {
                    bleUnlockPending = false
                    unlockFallbackRounds = 0
                    log("✓ 状态核实：已解锁")
                } else if v == Logic.V_FALLBACK {
                    if dispatchFallback(unlock: true) {
                        unlockFallbackRounds += 1
                        bleUnlockPending = false
                        log("蓝牙回执成功，但车机仍报已锁 → 改用网络补开锁")
                    }
                } else if v == Logic.V_EXPIRE {
                    bleUnlockPending = false
                    log("开锁核实超时或已被后续操作覆盖，不再补发")
                }
            }
        }

        // 网络通道的"受理"核实。必须是一次**在指令之后**到达的锁态，
        // 不能用"本来就等于期望值"蒙过去（比如对着一辆已锁的车再点一次锁车）。
        if netPendAt > 0 {
            let age = now - netPendAt
            let framed = lastArmedFrameAt > netPendAt
            if framed && armed == !netPendUnlock {
                let wasUnlock = netPendUnlock
                let wasAuto = netPendAuto
                netPendAt = 0
                netUnconfirmed = false
                log("✓ 车机已确认：\(wasUnlock ? "已解锁" : "已锁车")（状态帧翻转，耗时 \(age) ms）")
                if !wasUnlock {
                    autoLockFails = 0
                    autoLockRetryAt = 0
                    if wasAuto && store.notifyEnabled {
                        let d = notifyDistText()
                        Notify.shared.autoLocked(distText: d)
                        log("· 已发通知：已自动锁车" + (d.isEmpty ? "" : " · \(d)"))
                    }
                    whyText = "已锁车"
                } else {
                    whyText = "已解锁"
                }
            } else if age > Logic.VERIFY_WINDOW_MS {
                let wasUnlock = netPendUnlock
                // ── 还没翻转：继续重发，直到车机确认或到轮次上限（1.25）──
                //
                // 1.22 是「20 秒没等到 → 报未确认 → 45 秒后再试一次，最多 3 次」。
                // 实测这套节奏太急：地库里车机刚唤醒时第一条指令经常直接丢掉，
                // 「试两次就放弃」的结果是人走到车边打不开门，还以为是蓝牙坏了。
                // 现在改成每 20 秒一轮、最多 4 轮，一确认就停。
                // 1.50：自动锁车只补 1 轮。人已经在走开，车机 183 秒才上报一次，
                // 「20 秒没等到状态帧」是常态；按 4 轮补发就是 5 条指令 + 100 秒查询风暴。
                let maxRounds = (!wasUnlock && netPendAuto)
                    ? Logic.AUTO_LOCK_MAX_ROUNDS
                    : Logic.VERIFY_MAX_ROUNDS
                if netPendRounds < maxRounds {
                    netPendRounds += 1
                    netPendAt = now
                    log("↻ 车机还没确认\(wasUnlock ? "开锁" : "锁车") → 第 \(netPendRounds)/\(maxRounds) 轮重发")
                    whyText = "重发\(wasUnlock ? "开锁" : "锁车")，第 \(netPendRounds) 轮"
                    if !dispatchFallback(unlock: wasUnlock) {
                        log("· 上一条指令还没结束，下一拍再重发")
                    }
                } else {
                    netPendAt = 0
                    netUnconfirmed = true
                    log("⚠ 已重发 \(maxRounds) 轮，车机仍未确认\(wasUnlock ? "开锁" : "锁车")")
                    if !wasUnlock {
                        // 1.29：不再叠加「45 秒后再锁 3 次」。本次到访的锁车指令
                        // 已经发过 4 轮，车要么已经锁上（只是状态帧没回来），要么
                        // 链路确实不通 —— 再发既锁不上车，又刷通知、耗流量。
                        // 如实报「未确认」并通知用户手动核对，比闷头重发安全。
                        autoLockFails = 0
                        autoLockRetryAt = 0
                        if store.notifyEnabled {
                            // 返回值是「是否真的发出去」，这里不用，加 _ = 消掉编译警告
                            _ = Notify.shared.lockUnconfirmed(distText: notifyDistText())
                        }
                        whyText = "⚠锁车没确认"
                    } else {
                        // 1.52：开锁一直没确认，必须把「本次到访已开过」还回去。
                        // 之前这里只写一句话就结束，标记还留着 —— 车锁着、人站在
                        // 车边、判定却认为「开过了」，只能走开 30 秒才解除。
                        // 这是罚站里最钝的一条：跟信号无关，纯粹是漏了归还。
                        clearVisitOnUnlockFail()
                        // 1.53：这条以前只写界面，不进统计 —— 于是「网络受理就算成功」
                        // 会把这个数字算高的。失败原因至少留一笔，方便下次定位。
                        Stats.noteFail("开锁重发 \(maxRounds) 轮未确认")
                        whyText = "⚠开锁没确认"
                    }
                }
            }
        }

        // 网络指令等确认期间，蓝牙通常已经断了，一帧状态都收不到 —— 只能主动查。
        // 8 秒一次：车机 3 秒一帧，云端查询来回 1~2 秒，再密就是白烧流量。
        // 用 lastPollAt 兜住，refreshStatus 内部再调回 checkVerify 也不会成环。
        //
        // 仅蓝牙模式跳过：核实要靠车机状态帧，用户要的就是一条网络请求都不发。
        if store.chMode != Logic.MODE_BLE, netPendAt > 0, now - lastPollAt > 8000 {
            lastPollAt = now
            refreshStatus()
        }
    }

    /// 核实失败时补一次网络指令。补发前把通道标记改成网络，
    /// 否则网络成功后 markDone 会以为还是蓝牙，又留下一个待核实标记。
    ///
    /// - Returns: 是否真的发出去了。false 表示此刻正有别的指令在跑，
    ///   调用方不要清掉待核实标记，下一拍再试。
    @discardableResult
    private func dispatchFallback(unlock: Bool) -> Bool {
        // 仅蓝牙模式：蓝牙失败就是失败，不许偷偷转网络。
        // 用户选这个模式要的就是「一条网络指令都不发」。
        if store.chMode == Logic.MODE_BLE {
            log("· 仅蓝牙模式：不转网络，这一笔放弃")
            return false
        }
        guard !acting else { return false }
        pendingUnlock = unlock
        pendingChannel = Logic.CH_NET
        lastActionUnlock = unlock
        acting = true
        actingDir = unlock ? 1 : 2
        netPerform(unlock: unlock)
        return true
    }

    // MARK: 开锁后 10 分钟守夜（1.32）

    /// 开锁成功时调一次。四个成功分支都要调，漏一个就会出现"开锁了但没人守"。
    private func beginUnlockWatch(_ now: Int64) {
        unlockWatchAt = now
        unlockDoorSeen = false
        unlockWatchDone = false
        guard unlockWatchTimer == nil else { return }
        let t = Timer.scheduledTimer(withTimeInterval: 20, repeats: true) { [weak self] _ in
            self?.unlockWatchTick()
        }
        t.tolerance = 5
        unlockWatchTimer = t
    }

    private func stopUnlockWatch() {
        unlockWatchTimer?.invalidate()
        unlockWatchTimer = nil
        unlockWatchAt = 0
        unlockWatchDone = false
        unlockDoorSeen = false
    }

    /// 门位一变就记一笔：开过门 = 人上车了，这次不用再守。
    private func noteDoorForUnlockWatch(_ open: Bool) {
        if open && unlockWatchAt > 0 { unlockDoorSeen = true }
    }

    private func unlockWatchTick() {
        guard unlockWatchAt > 0, !unlockWatchDone else { return }
        let now = CarAPI.nowMs()
        if unlockDoorSeen {
            unlockWatchDone = true
            stopUnlockWatch()
            return
        }
        guard now - unlockWatchAt >= 600_000 else { return }
        unlockWatchDone = true
        unlockWatchTimer?.invalidate()
        unlockWatchTimer = nil
        if ble.isConnected {
            // 用户明确要的边界：蓝牙还在 = 人可能就在车边，不回锁。
            log("· 开锁 10 分钟未开门，蓝牙还连着 → 不回锁")
            return
        }
        log("▶ 开锁 10 分钟未开门，蓝牙已断 → 按断开即锁规则处理")
        queryAfterLinkLost()
    }

    // MARK: 小电池电压（1.32）

    /// 低于 10.8V 推一条。只采信真实读数：空串 / 0 一律当没数据，不误报。
    private func checkBatteryLow(_ voltText: String) {
        guard store.notifyEnabled else { return }
        // 1.81：与界面 / 启动兜底同一口径（平台给「125」= 12.5V，给小数就原样）。
        // 以前直接拿原始串和 10.8 比：125 永远过不去 → 低电压提醒从来没触发过。
        guard let v = voltValue(voltText), v > 1, v < 10.8 else { return }
        let now = CarAPI.nowMs()
        // 6 小时一条就够：停车时电压本来就低，反复弹只会让人关掉通知
        guard lastBatteryNotifyAt == 0 || now - lastBatteryNotifyAt > 6 * 3_600_000 else { return }
        lastBatteryNotifyAt = now
        log("⚠ 小电池电压 \(String(format: "%.1f", v))V 偏低，已发通知")
        Notify.shared.batteryLow(volt: v)
    }

    // MARK: 手动刷新 / 地点名称（1.32）

    /// 手动刷新车辆状态。
    ///
    /// 1.41 订正：以前这里发的是 `303505`，那个码在原版 1.0.6 的包里
    /// **一次都没出现**（145 MB 反编译文本 grep 计数 0），是早期猜的。
    /// 服务端收到未知 txncode 只会丢掉，所以「点了刷新、车机没反应」是必然结果。
    ///
    /// 原版的做法在 `TrackFlowController$MyOnDelay.onTimer()` 里：
    /// `callAction("actions.device.303598", 60000, "")`
    /// ＋ `callAction("actions.device.203100", 1900, "")`。
    /// 也就是：先发 **303598** 让车机现在报一次，再查 **203100** 拿结果。
    /// 这里照它做，并把「发了什么 / 服务端怎么回 / 最后读到没读到」全记日志。
    func manualRefresh() {
        // 下发前这两个时间戳，用来判断「后来读到的是不是新的」。
        //
        // 1.44：以前只记 `reportedAt`（= tdt，定位时间）。车停着不动时 tdt
        // 几小时都不变，于是每次刷新都判成「车机没报新数据」—— 明明服务端
        // 3 分钟前刚收到车机心跳，提示却在说失联。现在两个都记：tdt 看位置
        // 有没有挪，sdt 看车机还活着没。
        // 连点两下会并发两条查询、两个轮询，结论互相覆盖。直接挡住。
        guard !refreshing else { return }
        refreshing = true
        refreshSeq += 1
        let seq = refreshSeq
        // 兜底：正常路径由 pollFresh 收尾；万一底层连接卡死没回调，
        // 也不能让按钮永远灰着（用户会以为刷新坏了）。
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self] in
            guard let self = self else { return }
            if self.refreshSeq == seq { self.refreshing = false }
        }
        let beforeTdt = car?.tdt ?? 0
        let beforeSdt = car?.sdt ?? 0
        refreshNote = "正在读取最新状态"
        // 2.05：点「刷新车辆状态」时两个账号一起刷 —— A 账号走上面的 203100，
        // B 账号（菱菱邦）顺带读一次车况。没登录 B 账号时 refresh() 内部会跳过。
        LLBStore.shared.refresh()
        // 1.47 对齐原版：原版「刷新」按钮走的是 `SendAction.queryDevStForce()`
        // = `callAction("actions.device.203100", -1, "")`，就一条查询，没有别的。
        // 1.42~1.46 这里先发 303598 再干等 65 秒回执 —— 实测 303598 根本不会让
        // 车机额外应答（1.45 三轮验证），等于每次刷新都白挂一条连接 65 秒。
        log("▶ 手动刷新：读 203100（= 原版 queryDevStForce）")
        ensureSession { ok in
            guard ok else {
                self.refreshing = false
                self.noteRefresh("会话失效")
                self.log("⚠ 没有有效会话，刷新没做成")
                return
            }
            DispatchQueue.main.async {
                // 5 拍 × 2 秒：203100 是秒回的（不是等车机回执的控制类），
                // 通常第一拍就拿到；后面几拍是防服务端抖动。
                self.pollFresh(tdt0: beforeTdt, sdt0: beforeSdt, left: 5, spent: 0)
            }
        }
    }

    /// 写一句刷新结论（2.48：清空统一交给 refreshNote 的 didSet，3 秒）。
    private func noteRefresh(_ s: String) {
        refreshNote = s
    }

    /// 等车机把新数据报上来。
    ///
    /// 303598 只是「通知车机去报」，车机走 2G/4G 回来要几秒到十几秒，
    /// 这一刻平台里还是旧数据。以前只等 2.5 秒读一次，多半读到的还是旧的，
    /// 看着就像「指令没生效」。原版是 1.9 秒后读一次、同时靠 202110 推送补；
    /// 我们没有长连接，所以改成每 2 秒读一次、最多 15 次（30 秒）。
    ///
    /// 1.44 判定规则（实测出来的，别改回去）：
    /// - `tdt` 变新 → 位置真的更新了，立刻收工；
    /// - `tdt` 没变但 `sdt` 在 4 分钟内 → **车机是活的**，平台里这条就是最新
    ///   数据（车没动，位置本就不该变），算刷新成功，不用干等 30 秒；
    /// - 两个都旧 → 车机真没响应，把「最后上报在几点」写出来。
    private func pollFresh(tdt0: Int64, sdt0: Int64, left: Int, spent: Int) {
        refreshStatus { c in
            if let c = c {
                let tdt = c.tdt > 0 ? c.tdt : 0
                let sdt = c.sdt > 0 ? c.sdt : 0
                let posNew = tdt0 > 0 && tdt > tdt0
                let beatNew = sdt0 > 0 && sdt > sdt0
                if posNew || beatNew {
                    if posNew {
                        let when = CarAPI.fmt("HH:mm:ss", Date(timeIntervalSince1970: Double(tdt)))
                        self.noteRefresh("✓ 位置已更新")
                        self.log("✓ 状态已刷新（等了 " + String(spent) + " 秒），位置时间 " + when)
                    } else {
                        self.noteRefresh("✓ 车机在线，位置没变")
                        self.log("✓ 车机有回（等了 " + String(spent) + " 秒），位置没动，数据已是最新")
                    }
                    self.refreshing = false
                    return
                }
                // 6 秒后还没等到变化：只要车机最近 4 分钟内报过，就已经是最新数据了
                let ageSec = CarAPI.nowMs() / 1000 - sdt
                if spent >= 6 && sdt > 0 && ageSec <= 240 {
                    let mins = Int(max(0, ageSec) / 60)
                    self.noteRefresh("✓ 车机在线，位置没变")
                    self.log("✓ 车机在线（等了 " + String(spent) + " 秒），\(mins) 分钟前有上报，车停着位置不会变")
                    self.refreshing = false
                    return
                }
            }
            guard left > 1 else {
                // 读不到新数据也要把「车机最后一次上报是什么时候」写清楚，
                // 否则用户只看到界面数字没变，没法判断是车没动还是指令没生效。
                var tail = ""
                var head = "✗ 车机没响应"
                if let c = c, c.sdt > 0 {
                    let mins = Int(max(0, CarAPI.nowMs() / 1000 - c.sdt) / 60)
                    tail = "；车机最后上报 " + CarAPI.fmt("MM-dd HH:mm",
                            Date(timeIntervalSince1970: Double(c.sdt))) + "（\(mins) 分钟前）"
                    head = "✗ 车机没响应"
                }
                self.refreshing = false
                self.noteRefresh(head)
                self.log("✗ 读了 8 秒车机还是老数据" + tail + "（休眠、信号差，或车停着没动）")
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
                self.pollFresh(tdt0: tdt0, sdt0: sdt0, left: left - 1, spent: spent + 2)
            }
        }
    }

    // MARK: 历史轨迹补录（1.40）

    /// 从车机把最近 N 天的轨迹补进本机。
    ///
    /// 只读：走 901011（原版 `HistoryController.onQueryHis`），不会叫醒车机、
    /// 也不会改任何配置。拿到点就存进本地轨迹库，历史页照常按天显示。
    ///
    /// 为什么要「按天问」而不是像原版那样一次拿一个月：原版那个按天列表用的
    /// 指令码是从服务器下发的配置里读的（键名 `dayqry`），包里没有写死，
    /// 所以这里退一步，按天问、按天存。等哪天抓到那个码，换成一次拿一个月即可。
    ///
    /// `progress(got)`：每补到一天就回调一次（主线程），界面可以边补边显示，
    ///                  不用等 30 天全部问完才出东西。
    /// `done(got)`：got 是补到天数的条数；-1 表示没有有效会话。
    func syncHistory(days: Int,
                     progress: @escaping (Int) -> Void = { _ in },
                     done: @escaping (Int) -> Void) {
        let n = max(1, min(31, days))
        ensureSession { ok in
            guard ok else {
                self.log("⚠ 历史轨迹：没有有效会话，补不了")
                done(-1)
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                var got = 0
                var skipped = 0
                let cal = Calendar.current
                let today = cal.startOfDay(for: Date())
                for i in 0..<n {
                    guard let d = cal.date(byAdding: .day, value: -i, to: today) else { continue }
                    let sec = Int64(d.timeIntervalSince1970)
                    let key = TrackStore.key(d)

                    // 本地已经有这一天了就别再问一次：
                    //  · 今天 —— 本地是实时的，比服务端（有滞后）更全，本地有 2 点就够；
                    //  · 往日 —— 50 点以上基本是上次从服务端补回来的整天，不必重拉。
                    // 这一步让「第二次进历史页」几乎不发请求。
                    let have = TrackStore.shared.points(day: key).count
                    if (i == 0 && have >= 2) || (i > 0 && have >= 50) {
                        skipped += 1
                        continue
                    }

                    do {
                        let pts = try self.api.historyPath(dayStartSec: sec)
                        if pts.count >= 2 {
                            TrackStore.shared.merge(day: key, pts: pts)
                            got += 1
                            // 带上首末时间：能一眼看出补回来的是整天还是只有一段
                            var span = ""
                            if let a = pts.first?.ts, let b = pts.last?.ts, a > 0, b > 0 {
                                span = " " + CarAPI.fmt("HH:mm", Date(timeIntervalSince1970: Double(a) / 1000))
                                     + "–" + CarAPI.fmt("HH:mm", Date(timeIntervalSince1970: Double(b) / 1000))
                            }
                            self.log("· 历史 " + key + "：" + String(pts.count) + " 点" + span)
                            // 边补边通知界面：第一条就立刻能看见，不用等 30 天
                            let g = got
                            DispatchQueue.main.async { progress(g) }
                        } else {
                            self.log("· 历史 " + key + "：服务端没有点")
                        }
                    } catch {
                        let m = (error as? LocalizedError)?.errorDescription ?? "\(error)"
                        self.log("✗ 历史 " + key + "：" + m)
                    }
                }
                if skipped > 0 {
                    self.log("· 历史：本地已有 " + String(skipped) + " 天，跳过没再问")
                }
                DispatchQueue.main.async { done(got) }
            }
        }
    }

    /// 取某一天的**服务端行程列表**（901010）。这是「和原版数据匹配」的正路：
    /// 原版那一条条的里程/最高速/起止地址都是这个接口直接给的，不是本地拿点重算的。
    ///
    /// `dayKey` 形如 "yyyyMMdd"。只读，不会叫车机。
    /// `done(rows)`：rows 是解析好的行程，空数组也可能是「那天确实没行程」或「没会话」。
    func syncHistoryTrips(dayKey: String,
                          done: @escaping ([CarAPI.HistoryTrip]) -> Void) {
        ensureSession { ok in
            guard ok else {
                self.log("⚠ 行程列表：没有有效会话")
                done([])
                return
            }
            // "yyyyMMdd" → 当天 0 点的 unix 秒
            let f = DateFormatter()
            f.dateFormat = "yyyyMMdd"
            f.locale = Locale(identifier: "en_US_POSIX")
            f.timeZone = TimeZone.current
            guard let d = f.date(from: dayKey) else {
                self.log("⚠ 行程列表：日期键解析失败 " + dayKey)
                done([])
                return
            }
            let sec = Int64(d.timeIntervalSince1970)
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let rows = try self.api.historyTrips(dayStartSec: sec)
                    self.log("· 行程 " + dayKey + "：服务端给了 " + String(rows.count) + " 条")
                    DispatchQueue.main.async { done(rows) }
                } catch {
                    let m = (error as? LocalizedError)?.errorDescription ?? "\(error)"
                    self.log("✗ 行程 " + dayKey + "：" + m)
                    DispatchQueue.main.async { done([]) }
                }
            }
        }
    }

    /// 经纬度 → 地名（高德逆地理编码）。
    /// 三条约束：没有 key 不请求；同一点位 5 分钟内不重复请求；失败保持上一次的名字，
    /// 不要把界面清空 —— 用户看到"定位中"闪来闪去比看到一个稍旧的地名更烦。
    private func resolvePlace(_ c: CarAPI.Car) {
        // 1.33：key 从 Store 统一取 —— 用户没填过时返回内置 key，所以默认就能显示地名。
        let key = store.amapKey
        guard !key.isEmpty else { return }
        guard let lat = Double(c.lat), let lng = Double(c.lng), lat != 0, lng != 0 else { return }
        let now = CarAPI.nowMs()
        let moved = abs(lat - placeLat) > 0.005 || abs(lng - placeLng) > 0.005
        if placeAt > 0, now - placeAt < 300_000, !moved { return }
        placeAt = now
        placeLat = lat
        placeLng = lng
        // 1.36：车机给的是 GPS 原始坐标（WGS-84），高德 regeo 默认按 GCJ-02 理解
        // 传进去的东西。不换一次，问到的就是 500 米外那个路口的地名。
        // 上面 placeLat/placeLng 存的仍是原始值 —— 判「车有没有挪」要跟 c.lat 比。
        let p = MapGeo.display(lat: lat, lng: lng)
        let url = "https://restapi.amap.com/v3/geocode/regeo?key=\(key)"
            + "&location=\(String(format: "%.6f,%.6f", p.longitude, p.latitude))"
            + "&extensions=base&radius=200&output=json"
        guard let u = URL(string: url) else { return }
        URLSession.shared.dataTask(with: u) { [weak self] data, _, _ in
            // 注意 `try? x as? T` 会被解析成 `try? (x as? T)`，得到双层可选，
            // 必须先解 JSONSerialization 的结果再转字典，否则 obj 还是个可选、下标编译不过。
            guard let self = self, let data = data,
                  let any = try? JSONSerialization.jsonObject(with: data),
                  let obj = any as? [String: Any],
                  let re = obj["regeocode"] as? [String: Any] else { return }
            let addr = (re["formatted_address"] as? String) ?? ""
            guard !addr.isEmpty else { return }
            DispatchQueue.main.async {
                // 高德对无结果会给空数组，这里已经用 String 判过，不会再踩
                self.placeText = addr
            }
        }.resume()
    }

    /// 1.33：改了高德 key 之后清掉「同一点位 5 分钟内不重复请求」的缓存。
    ///
    /// 输入框是逐字符回调的，这里必须防抖 —— 直接每次刷新会变成敲 32 下打 32 条请求。
    /// 停手 1.5 秒才真正查一次，结果跟手，又不会把免费配额刷掉。
    func resetPlaceCache() {
        placeAt = 0
        placeLat = 0
        placeLng = 0
        placeReloadWork?.cancel()
        let w = DispatchWorkItem { [weak self] in
            self?.refreshStatus()
        }
        placeReloadWork = w
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5, execute: w)
    }

    // MARK: 状态刷新

    /// 带回调版（1.30）。断连后「查完再决定要不要锁车」必须拿到结果。
    ///
    /// 失败也回调 `nil` —— 不回调的话调用方会一直等，等于把补锁这件事静默吞掉。
    /// 不要另外写一个无参重载：带默认值的同名函数会让 `refreshStatus()` 产生歧义。
    func refreshStatus(_ done: ((CarAPI.Car?) -> Void)? = nil) {
        let epoch = sessionEpoch
        ensureSession { ok in
            guard ok, epoch == self.sessionEpoch else { done?(nil); return }
            DispatchQueue.global(qos: .userInitiated).async {
                let c = self.api.status()
                DispatchQueue.main.async {
                    guard epoch == self.sessionEpoch, let c = c else { done?(nil); return }
                    self.applyCar(c)
                    done?(c)
                }
            }
        }
    }

    /// 把一条状态落到界面上。1.46 从 `refreshStatus` 里抽出来，
    /// 因为现在有两条路会拿到状态（普通查询 / 长连接轮询），落的动作必须完全一样，
    /// 否则长连接那条会少记轨迹点或少算车门，两边数据就对不上了。
    private func applyCar(_ c: CarAPI.Car) {
        car = c
        // 1.35：顺手落一个轨迹点。放这里而不是地图页里，是因为轨迹要在
        // 「后台也是一直在查状态」的情况下才连贯 —— 地图页关掉也得记。
        // 15 米内的重复点 TrackStore 自己会丢。
        // 1.38：带上速度 —— 原版回放时每个点都显示 KM/H，
        // 没有速度这一列，回放页那行数字就是空的。
        TrackStore.shared.append(lat: Double(c.lat) ?? 0,
                                 lng: Double(c.lng) ?? 0,
                                 at: c.reportedAt > 0 ? c.reportedAt : c.fetchedAt,
                                 kph: Double(c.speedKph))
        updateVehState(acc: c.acc, eng: c.eng, speedKph: c.speedKph)
        applyCloudDoor(c)
        // 1.64：车门 / 锁车 / 启动 变化提醒。云端状态可能是几分钟前的快照，
        // 只有「车机最近 3 分钟内真上报过」（sdt）才拿去比变化，免得拿旧状态误报。
        let nowSec = CarAPI.nowMs() / 1000
        if c.sdt > 0 && nowSec - c.sdt <= 180 {
            // 1.77：启动位没置 1 但小电瓶电压 ≥13V 时，变化提醒也按「已启动」口径
            // 2.48：充电中 DC-DC 补电也会把电压抬到 ≥13V，此时电压兜底失效。
            let voltStarted = LLBStore.shared.status?.isCharging == true ? false : voltSaysStarted(c.volt)
            trackChanges(src: "云端", armed: c.armed,
                         door: c.doorValid ? c.doorOpen : nil,
                         acc: c.acc || voltStarted, eng: c.eng || voltStarted)
        }
        checkBatteryLow(c.volt)
        resolvePlace(c)
        if c.reportedAt > 0 {
            // 1.15 的修复搬过来：这里以前是直接 `armed = c.armed`，
            // 绕过了「车辆自锁抑制」。蓝牙断着、只能靠网络查状态时，
            // 熄火关门车自己上锁，人还在旁边，下一拍就会把车又解开。
            applyArmed(c.armed)
            // 网络状态是权威的，可直接用来核实蓝牙回执
            checkVerify(now: CarAPI.nowMs())
        }
        // 2.12：车况落地后写一份缓存，下次冷启动直接显示上次状态
        cacheACarState()
    }

    /// 2.12：把当前 A 账号车况写进本地缓存。`applyCar` 每拿到一条状态就写一次，
    /// 冷启动 `init` 里读回，顶部不再「未锁车 → 已锁车」闪变。
    private func cacheACarState() {
        let st = ACarState(car: car,
                           armed: armed,
                           armedKnown: armedKnown,
                           vehStateText: vehStateText,
                           vehStateShown: vehStateShown,
                           placeText: placeText,
                           cachedAt: CarAPI.nowMs() / 1000)
        Store.shared.saveACarState(st)
    }

    /// 1.63：蓝牙断开时，用云端状态里的门位兜底显示。
    ///
    /// 只改显示字段（doorShown / doorText / doorAlert），**不写** doorKnown /
    /// doorOpen / doorMs —— 那三个是「门没关好不锁车」闸门的依据，而云端门位
    /// 是车机上一次上报的快照（车停着可隔几分钟才更新），拿它拦锁车有可能把车
    /// 一直拦在未锁状态。蓝牙连着时以 3 秒状态帧为准，这里不插手。
    private func applyCloudDoor(_ c: CarAPI.Car) {
        guard c.doorValid, !ble.isConnected else { return }
        let open = c.doorOpen
        let changed = !doorShown || doorAlert != open
        doorShown = true
        doorAlert = open
        doorText = "车门：" + (open ? "有门开着" : "全关")
        if changed {
            log("· 云端门位 → " + (open ? "有车门开着（全车）" : "四门全关"))
        }
    }

    /// 1.64：车门 / 锁车 / 启动 的变化统一从这里过。
    ///
    /// 蓝牙 3 秒状态帧和云端快照各喂一次；哪一位翻了就发一条本地通知并记日志
    /// （对应原版 `SendTcpStatus.checkStatus` 对 `lockst/eng/trunk/dorst` 的比对）。
    /// 几条边界：
    /// - 首次只记基准不提醒（刚打开 App 不该连弹「已锁车」）；
    /// - 自己刚点过的开锁 / 锁车 / 启停 20 秒内不重复提醒（界面与回执已有反馈，
    ///   自动锁车也有自己的通知）；
    /// - 蓝牙帧每 3 秒来着时，云端快照可能比它旧，不让云端插嘴；
    /// - 同一句 15 秒内不重复弹（两个来源来回抖时防刷屏）。
    /// - `acc/eng` 传 nil 表示这一路没带电源位（蓝牙帧 body[5] 的 0x18 全 0 时不可信）。
    private func trackChanges(src: String, armed: Bool?, door: Bool?, acc: Bool?, eng: Bool?) {
        let now = CarAPI.nowMs()
        if src == "蓝牙" {
            chgBleAt = now
        } else if now - chgBleAt < 15_000 {
            return
        }
        let cat: Int?
        if acc == nil && eng == nil {
            cat = nil
        } else {
            cat = (eng ?? false) ? 2 : ((acc ?? false) ? 1 : 0)
        }
        if !chgReady {
            chgReady = true
            if let a = armed { chgArmed = a }
            if let d = door { chgDoor = d }
            if let c = cat { chgEngCat = c }
            return
        }

        var notes: [(String, String, Bool)] = []   // 标题 / 副文 / 是否出声
        var skipped: [String] = []

        if let d = door {
            if let old = chgDoor, old != d {
                if d {
                    notes.append(("车门被打开", src + "上报：有车门开着", true))
                } else {
                    notes.append(("车门已全部关闭", src + "上报：四门全关", false))
                }
            }
            chgDoor = d
        }
        if let a = armed {
            // 1.71：启动 / 行驶中车机把设防位清 0（vst=000018A0），不是真的解锁 ——
            // 车在行车自动落锁。按「已锁车」比，别在开车时弹「车辆已解锁」。
            // 1.72：行驶中被手动开过锁（driveUnlocked）则恢复按未锁处理。
            let eff = a || driveLocked
            if let old = chgArmed, old != eff {
                let own = now - max(lastUnlockAt, lastLockAt) < 20_000
                if own {
                    skipped.append(eff ? "已上锁" : "已解锁")
                } else if eff {
                    notes.append(("车辆已上锁", src + "上报：车锁已设防", false))
                } else {
                    notes.append(("车辆已解锁", src + "上报：车锁未设防", false))
                }
            }
            chgArmed = eff
        }
        if let c = cat {
            if let old = chgEngCat {
                if old != c {
                    let own = engineCmdAt > 0 && now - engineCmdAt < 25_000
                    var title = ""
                    var body = src + "上报："
                    switch (old, c) {
                    // 1.76：这是电车，没有发动机 / 怠速；0x10 位是「车辆启动（READY）」位
                    case (_, 2):
                        title = "车辆已启动"
                        body += "车辆已上电启动"
                    case (2, 1):
                        title = "车辆已熄火"
                        body += "车辆已停止启动，ACC 仍通电"
                    case (2, 0), (1, 0):
                        title = (old == 2) ? "车辆已熄火" : "车辆已断电"
                        body += "已下电"
                    case (0, 1):
                        title = "车辆已通电"
                        body += "ACC 已打开，车辆未启动"
                    default:
                        break
                    }
                    if !title.isEmpty {
                        if own {
                            skipped.append(title)
                        } else {
                            notes.append((title, body, c == 2))
                        }
                    }
                }
            }
            chgEngCat = c
        }

        for s in skipped {
            log("· 状态变化：\(s)（本机刚下过指令，不重复提醒）")
        }
        guard !notes.isEmpty else { return }
        for n in notes {
            log("· 状态变化：\(n.0)（\(src)）")
        }
        guard store.notifyEnabled else { return }
        let key = notes.map { $0.0 }.joined(separator: "|")
        if key == chgLastKey && now - chgLastAt < 15_000 { return }
        chgLastKey = key
        chgLastAt = now
        if notes.count == 1 {
            _ = Notify.shared.carChanged(title: notes[0].0, body: notes[0].1, sound: notes[0].2)
        } else {
            _ = Notify.shared.carChanged(title: "车辆状态变化",
                                         body: notes.map { $0.0 }.joined(separator: " · "),
                                         sound: notes.contains { $0.2 })
        }
    }

    // MARK: 状态推送长连接（1.47）

    /// **3011 端口的状态订阅**，这才是原版真正的实时通道。
    ///
    /// 1.46 我下过「这套协议没有推送」的结论，那是错的：当时拿 3050 的报文格式
    /// （8 字节十进制长度 + JSON + 签名）去连 3010/3011，服务端当然不理。
    /// 原版 `ConnTcpStatus$TcpThread.sendMsg()` 用的是完全不同的二进制头
    /// `'$' + 02 + 4位十六进制长度 + 8字节uid + 02`，而且连的是 **3011**
    /// （`SendTcpStatus.send()` 取 `getPortStatus2()`）。
    ///
    /// 实测：订阅一条 203100 之后，服务端主动推完整状态，并每 8 秒发一个 `^` 心跳；
    /// 车机每次上报都会推过来 —— 这就是「车一动手机立刻变」的来源，
    /// 不再是 15 秒一轮的干等。
    private var pushLink: PushLink?
    /// 正在等登录完再订阅，防止回前台连点两次建出两条连接
    private var pushStarting = false
    /// 推送连不上时的兜底：复用连接轮询（1.46 的做法，保留）
    private var liveConn: NetConn?
    private var liveTimer: Timer?
    private var liveFails = 0
    /// 兜底查询自己的失败计数（和推送分开，免得互相把对方的计数清零）
    private var pollFails = 0
    /// 推送连续失败几次后降级成轮询
    private let pushGiveUp = 6
    /// 界面上显示长连接状态
    @Published var liveNote = ""

    func startLiveLink() {
        guard store.liveLink else { return }
        if pushLink != nil || pushStarting { return }
        pushStarting = true
        liveFails = 0
        liveNote = "连接推送中…"
        log("· 状态推送：连 3011 订阅 " + CarAPI.CODE_STATUS)
        // 会话没有就先登录，登录完再订阅（uid/ssk 都是登录才有的）
        ensureSession { ok in
            self.pushStarting = false
            guard ok, self.running, self.store.liveLink else {
                if !ok { self.liveNote = "没有会话，推送没连上" }
                return
            }
            self.openPush()
            // 推送管「有变化立刻知道」，这条管「没变化时也知道车机还活着」
            self.startLivePoll()
        }
    }

    /// 建一条新的推送连接。断线重连由 `PushLink` 自己处理（1 秒后重订），
    /// 这里只在「彻底不行」时降级成轮询。
    private func openPush() {
        pushLink?.stop()
        let link = PushLink()
        pushLink = link

        link.onState = { [weak self] ok, msg in
            guard let self = self else { return }
            DispatchQueue.main.async {
                guard self.pushLink === link else { return }
                if ok {
                    self.liveFails = 0
                    self.liveNote = "推送已订阅 · 等车机上报"
                } else {
                    self.liveFails += 1
                    // 短暂断线由 PushLink 自己重连（1 秒一次）。连 6 次都不成就
                    // 说明这条路在当前网络下走不通，停掉推送、只留 30 秒兜底查询；
                    // 等下次回到前台会再试一次。
                    if self.liveFails >= self.pushGiveUp {
                        self.log("⚠ 推送连续 \(self.liveFails) 次连不上，暂停推送，只走 30 秒查询：" + msg)
                        self.pushLink?.stop()
                        self.pushLink = nil
                        self.liveNote = "推送不可用 · 30 秒查询中"
                    } else {
                        self.liveNote = "推送重连中（第 \(self.liveFails) 次）"
                    }
                }
            }
        }

        link.onText = { [weak self] text in
            guard let self = self else { return }
            guard let c = CarAPI.parseStatusText(text) else { return }
            DispatchQueue.main.async {
                guard self.pushLink === link else { return }
                self.liveFails = 0
                let sdt = c.sdt > 0 ? c.sdt : c.tdt
                self.liveNote = sdt > 0
                    ? "推送正常 · 车机 " + CarAPI.fmt("HH:mm:ss",
                        Date(timeIntervalSince1970: Double(sdt))) + " 上报"
                    : "推送正常"
                self.applyCar(c)
            }
        }

        link.onBeat = { [weak self] in
            guard let self = self else { return }
            DispatchQueue.main.async {
                guard self.pushLink === link, self.liveFails == 0 else { return }
                // 心跳每 8 秒一个，只证明连接活着；界面上不刷屏，
                // 只有在还没有任何状态推送时才用它安抚一下。
                if self.liveNote.hasPrefix("推送已订阅") {
                    self.liveNote = "推送在线 · 等车机上报"
                }
            }
        }

        link.start(json: api.statusSubscribeJson(), uid: api.uid)
    }

    /// 推送不可用时的兜底，也是**推送的常规补充**：复用一条 3050 连接，
    /// 每 30 秒读一次 203100。
    ///
    /// 为什么推送之外还要它：实测（00:1x）车停着时车机每 183 秒照常上报，
    /// 但 3011 订阅端 120 秒一条都没收到 —— 服务端**只在状态真的变了才推**
    /// （车在动的那次，36 秒内连推 3 条）。所以「停车时界面上车机多久前上报」
    /// 这类信息，只能靠主动查。原版也是这个结构：`SendTcpStatus` 管推送，
    /// `SendAction.queryDevSt()` 管兜底查询，两条并行。
    private func startLivePoll() {
        guard liveTimer == nil else { return }
        log("· 状态兜底查询已开（每 30 秒读一次 203100）")
        let t = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            self?.liveTick()
        }
        t.tolerance = 5
        liveTimer = t
        liveTick()
    }

    func stopLiveLink() {
        let had = pushLink != nil || liveTimer != nil || liveConn != nil
        pushLink?.stop()
        pushLink = nil
        liveTimer?.invalidate()
        liveTimer = nil
        liveConn?.close()
        liveConn = nil
        liveFails = 0
        liveNote = ""
        if had { log("· 状态推送已关") }
    }

    private func liveTick() {
        guard running, store.liveLink else { return }
        guard !netBusy() else { return }
        guard api.hasSession else {
            // 会话没了（刚冷启动、刚换账号、或者服务端把 ssk 收了）：
            // 拉一次登录，下一拍照常跑。不在这里直接 return，否则长连接一旦
            // 赶上「没有 ssk」的那一刻就永久停摆，界面还显示着「已开启」。
            ensureSession { _ in }
            return
        }
        let json = api.statusRequestJson()
        let conn = liveConn ?? NetConn()
        liveConn = conn
        DispatchQueue.global(qos: .utility).async {
            do {
                let text = try conn.send(json, ioTimeoutSec: 10)
                guard let c = CarAPI.parseStatusText(text) else {
                    DispatchQueue.main.async {
                        self.pollFails += 1
                        if self.pushLink == nil { self.liveNote = "查询：回包解析不出来" }
                    }
                    return
                }
                DispatchQueue.main.async {
                    self.pollFails = 0
                    // 推送活着就以推送的文案为准，别两条路互相刷屏
                    if self.pushLink == nil {
                        let sdt = c.sdt > 0 ? c.sdt : c.tdt
                        self.liveNote = sdt > 0
                            ? "查询正常 · 车机 " + CarAPI.fmt("HH:mm:ss", Date(timeIntervalSince1970: Double(sdt))) + " 上报"
                            : "查询正常"
                    }
                    self.applyCar(c)
                }
            } catch {
                // 在 catch 里先把文案取出来：下面那个 escaping 闭包里再用
                // 隐式的 `error` 容易让人看着别扭，也容易在重构时踩坑。
                let msg = error.localizedDescription
                DispatchQueue.main.async {
                    self.pollFails += 1
                    if self.pushLink == nil {
                        self.liveNote = "查询断开，第 \(self.pollFails) 次"
                    }
                    // 连续 3 次（90 秒）都不行就收手，别一直空转耗电。
                    // 自动刷新那条老路还在，功能不会断。
                    if self.pollFails >= 3 {
                        self.log("⚠ 状态查询连续失败 3 次，先停掉：" + msg)
                        self.stopLiveLink()
                    }
                }
            }
        }
    }

    /// 有没有别的高优先级网络动作在跑（握手 / 登录）。
    /// 登录中途去查状态会拿到「没有会话」，白跑一趟还刷一条错误日志。
    private func netBusy() -> Bool {
        return loginInFlight || acting
    }

    // MARK: 围栏守卫（1.43）

    /// 只要 App 活着就每 60 秒判一次围栏。
    ///
    /// 为什么单独一个定时器：以前判定只挂在 MapPage 的 onAppear 和「实时追踪」
    /// 那个 60 秒循环里 —— 用户不进地图页、不点实时追踪，围栏就只是个画在地上
    /// 的圈。原版是车机自己判、越界由服务端推 ActionMapWarn，所以它 App 没开
    /// 也报警；我们没有长连接，做不到那一步，但至少不该依赖用户点了哪个按钮。
    private func startFenceWatch() {
        guard fenceWatchTimer == nil else { return }
        let t = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            self?.fenceWatchTick()
        }
        // 容差让它跟别的唤醒合并，不必每分钟硬醒
        t.tolerance = 12
        fenceWatchTimer = t
        fenceWatchTick()
    }

    private func fenceWatchTick() {
        guard fenceEnabled else { return }
        guard FenceStore.shared.list.contains(where: { $0.on }) else { return }
        // 还没有车辆数据就先拉一次，下一轮再判 —— 否则冷启动后一直没点刷新
        // 的话，围栏守卫等于空转。
        if car == nil {
            refreshStatus()
            return
        }
        guard let c = car,
              let lat = Double(c.lat), let lng = Double(c.lng),
              lat != 0, lng != 0 else { return }

        // FenceStore.evaluate 内部只在「圈内 ↔ 圈外」翻转时把 changed 置真，
        // 所以这里和地图页各判一次也不会重复报。
        let hits = FenceStore.shared.evaluate(lat: lat, lng: lng)
        for h in hits where h.changed {
            if !h.inside && h.fence.outAlert {
                let body = "「" + h.fence.name + "」已出圈，直线距离 "
                    + String(Int(h.meters)) + " 米"
                Notify.shared.fenceAlert(title: "车辆离开围栏", body: body)
                log("⚠ 车辆离开围栏 " + body)
            } else if h.inside && h.fence.inAlert {
                let body = "「" + h.fence.name + "」已进圈，直线距离 "
                    + String(Int(h.meters)) + " 米"
                Notify.shared.fenceAlert(title: "车辆进入围栏", body: body)
                log("⚠ 车辆进入围栏 " + body)
            }
        }
    }

    // MARK: 自动刷新（1.30）

    /// 打开自动刷新。只在前台有效 —— iOS 进后台后 Timer 必被挂起，
    /// 之前的版本用「回前台补一次」就是这个原因。
    private func startAutoRefresh() {
        autoRefreshEnabled = store.autoRefresh
        liveLinkOn = store.liveLink
        guard store.autoRefresh, autoRefreshTimer == nil else { return }
        let t = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            self?.autoRefreshTick()
        }
        // 容差让系统把这次唤醒和别的活儿合并，别每 60 秒硬醒一次
        t.tolerance = 8
        autoRefreshTimer = t
    }

    private func stopAutoRefresh() {
        autoRefreshTimer?.invalidate()
        autoRefreshTimer = nil
    }

    /// 2.17：低频兜底扫描（前台兜底）。自动模式开着时每 10 分钟轻量补扫一次车机。
    /// 只在「没连上且不在连接冷却期」时才真发请求，避免和冷却退避打架。
    /// 车机一直广播，这个兜底能保证人回来后最多 10 分钟内一定连上。
    ///
    /// ⚠ 注意：这是 `Timer`，iOS 进后台必被挂起（见 `onBackground`）。所以它只在前台/
    /// 半后台（系统短暂唤醒）生效；后台真正的自动重连靠 `ble.ensureConnected()` 交给
    /// CoreBluetooth 的 pending 连接，不靠这里。命名里的「后台」指「人不在车边/不操作」，
    /// 不是「App 在后台」。
    private func startBackgroundScan() {
        guard backgroundScanTimer == nil else { return }
        let t = Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { [weak self] _ in
            self?.backgroundScanTick()
        }
        t.tolerance = 30
        backgroundScanTimer = t
        log("· 兜底扫描已开启（每 10 分钟轻量补扫一次车机）")
    }

    private func stopBackgroundScan() {
        backgroundScanTimer?.invalidate()
        backgroundScanTimer = nil
    }

    private func backgroundScanTick() {
        guard running else { return }
        // 已经连上 / 正在连，不用补
        if ble.isConnected || ble.busy { return }
        // 连接冷却期内不抢跑，交给冷却结束后的 scheduleConnectAfterCool 兜底
        let now = CarAPI.nowMs()
        if now < connectCoolUntil { return }
        log("· 兜底扫描：补一次车机连接请求")
        ble.ensureConnected()
    }

    /// 界面上的开关。
    func setAutoRefresh(_ on: Bool) {
        store.autoRefresh = on
        autoRefreshEnabled = on
        if on {
            startAutoRefresh()
            log("· 自动刷新已开启（蓝牙断着时每 5 分钟查一次）")
            autoRefreshTick()
        } else {
            stopAutoRefresh()
            log("· 自动刷新已关闭")
        }
    }

    /// 界面上的「状态长连接」开关。
    func setLiveLink(_ on: Bool) {
        store.liveLink = on
        liveLinkOn = on
        if on {
            if running {
                startLiveLink()
            } else {
                log("· 状态推送已开，自动模式打开后生效")
                liveNote = "已开启，自动模式打开后生效"
            }
        } else {
            stopLiveLink()
            log("· 状态推送已关闭，退回 5 分钟自动刷新")
            liveNote = ""
        }
    }

    /// 定时器 60 秒一拍，但真正发不发由这里的闸门决定。
    ///
    /// 1.31 起频率分两档（用户主诉是省电，手动按钮兜底）。
    /// **1.50 起只有一档：5 分钟。** 原来「开了走远锁车 → 55 秒」是因为
    /// farLock 要靠新鲜锁态才敢判距离；现在判定只看「蓝牙断开够久」，
    /// 不再依赖高频查询 —— 而且车机停车熄火后本来 183 秒才上报一次，
    /// 55 秒一查有一次算一次都是白跑。要让状态更实时，开上面的「状态长连接」。
    ///
    /// 三条硬跳过缺一条，就会变成「偷偷联网、偷偷耗电」：
    /// 仅蓝牙模式、蓝牙正连着、正在执行指令。
    private func autoRefreshTick() {
        guard running, !isBackground else { return }
        if store.chMode == Logic.MODE_BLE { return }
        // 蓝牙连着就一次都不联网 —— 状态帧 + 回执已经够用
        if ble.isConnected { return }
        if acting { return }
        let now = CarAPI.nowMs()
        let gap: Int64 = 270_000
        if lastPollAt > 0 && now - lastPollAt < gap { return }
        lastPollAt = now
        log("· 自动刷新车辆状态")
        refreshStatus()
    }

    /// 1.75：BLE 状态帧本身没有车速，只能借用云端缓存 —— 但缓存必须够新鲜，
    /// 否则上一次行驶时的 40 km/h 会被一直沿用，停车熄火后仍判成「行驶中」。
    private func freshCloudSpeedKph() -> Int {
        guard let c = car else { return 0 }
        let now = CarAPI.nowMs()
        if c.reportedAt > 0 && now - c.reportedAt > 180_000 { return 0 }
        return max(0, c.speedKph)
    }

    /// 1.77：小电瓶电压兜底判启动（电车没有转速可看）。
    ///
    /// 实测这台车物理启动（READY）后，云端/BLE 的启动位不一定及时置 1，
    /// 但 DC-DC 一工作，小电瓶电压会从 12.x V 升到 13 V 以上（常见 13.8~14.4）。
    /// 平台给的是「伏 × 10」（125 = 12.5 V），已是小数就原样。
    ///
    /// 2.48：充电时 DC-DC 也会给小电瓶补电、把电压抬到 13.8~14.4V，
    /// 此时电压兜底会把「熄火锁车充电」误判成「已启动/Ready」。所以充电中
    /// 电压兜底失效，只认 vst 的启动位 eng（真 READY 才会上电）。
    private func voltValue(_ raw: String) -> Double? {
        let t = raw.trimmingCharacters(in: .whitespaces)
        guard let v = Double(t), v > 0 else { return nil }
        if v >= 30 && v < 300 { return v / 10 }
        if v >= 300 { return nil }
        return v
    }

    private func voltSaysStarted(_ raw: String) -> Bool {
        guard let v = voltValue(raw) else { return false }
        return v >= 13.0 && v < 18.0
    }

    /// 1.77：电压兜底只在云端快照够新鲜时生效（5 分钟内），
    /// 否则 App 长时间没联网，车早下电了还拿旧的 13.8V 当成「已启动」。
    /// 2.48：充电中电压兜底直接失效（见 voltSaysStarted 注释）。
    private func voltStartFallback() -> Bool {
        if LLBStore.shared.status?.isCharging == true { return false }
        guard let c = car else { return false }
        let now = CarAPI.nowMs()
        if c.fetchedAt > 0 && now - c.fetchedAt > 300_000 { return false }
        return voltSaysStarted(c.volt)
    }

    /// 把状态字折成「行驶中 / 已启动 / ACC 通电 / 熄火」。
    /// 电车没有发动机转速；启动判定 = 启动（READY）位 **或** 小电瓶电压 ≥ 13.0V。
    ///
    /// 蓝牙帧只带 ACC / 启动位，车速只有网络才有，所以两边各贡献一半。
    private func updateVehState(acc: Bool, eng: Bool, speedKph: Int) {
        let wasDrive = driveRunning
        let voltStarted = voltStartFallback()
        let powered = eng || voltStarted
        // 1.75/1.76/1.77：车辆没启动时车速一律按 0 —— 云端缓存车速和
        // 电源位是两路数据，拼在一起会把「启动后又下电」误判成行驶中。
        let sp = powered ? max(0, speedKph) : 0
        if liveSpeedKph != sp { liveSpeedKph = sp }
        let txt = Logic.vehicleStateText(speedKph: sp, acc: acc || voltStarted, eng: powered)
        if txt != vehStateText { vehStateText = txt }
        if !vehStateShown { vehStateShown = true }
        if !wasDrive, driveRunning {
            // 1.78：刚进入「已启动 / 行驶中」→ 作废还挂着的「连上即开」与「自锁后再开」，
            // 免得延迟回调（0.8 秒 / 自锁等待秒数）把正在开动的车解开。
            connectUnlockToken += 1
            st.flipAt = 0
        }
        // 1.72：熄火 / 非启动状态 → 行驶中手动解锁的记录作废，回到车机设防位口径
        if !driveRunning && driveUnlocked { driveUnlocked = false }
        // 1.99：熄火 → READY 原地锁态记录作废，普通停车由车机设防位 / 云端报锁
        if !driveRunning { readyAutoLocked = false }
    }

    /// 当前是否真的在屏幕上。省电退避按它分档，不能写死。
    private var screenOn: Bool {
        return UIApplication.shared.applicationState == .active
    }

    /// App 回到前台。原来靠定时器轮询网络，现在没有定时器了，
    /// 改成「一进前台就补一次真实状态」——这也正是用户最需要看到最新状态的时候。
    func onForeground() {
        guard signedIn else { return }
        isBackground = false
        endBgTask()
        log("· 回到前台")
        // 人就在眼前，退避从头算：这一下很可能就能连上，没必要还压着 5 分钟
        reconnectFails = 0
        nextReconnectAt = 0

        // 回前台不再无条件发请求。用户反复切进切出（看一眼、回条消息、再切回来）
        // 时，原来那版等于把网络轮询又加了回来 —— 见 Power.statusMinGapMs。
        let now = CarAPI.nowMs()
        let bleFresh = ble.lastSeenMs > 0 && (now - ble.lastSeenMs) < store.cfg.freshMs
        let gap = Power.statusMinGapMs(bleFresh: bleFresh)
        if store.chMode == Logic.MODE_BLE {
            log("· 仅蓝牙模式：跳过网络状态查询")
        } else if lastPollAt == 0 || now - lastPollAt >= gap {
            lastPollAt = now
            refreshStatus()
        } else {
            log("· 距上次查询 \(max(0, now - lastPollAt) / 1000)s（<\(gap / 1000)s），这次不查网络")
        }
        refreshStats()
        startAutoRefresh()
        // 2.25：回前台重启兜底扫描（进后台时已停掉）。它是前台兜底——
        // 车机一直广播、但 pending 连接因故没挂上时，每 10 分钟轻量补扫一次。
        if running { startBackgroundScan() }
        if running {
            // 1.47：推送的 socket 进后台必被系统掐掉，回前台得重新订阅。
            // 已经活着就不动，避免每次切前后台都重连一次。
            if store.liveLink && pushLink == nil {
                startLiveLink()
            }
            // 定位不再在这里拉起：1.25 起它完全由 decideAction 按「蓝牙有没有信号」决定，
            // 回前台先催一次连接 —— 连上了就一分钱定位电都不花。
            // 1.68：连续连接超时后的冷却期内不重连（人在远处反复切前后台，每次都会白等 10 秒）。
            let nowT = CarAPI.nowMs()
            if autoConnectAllowed(nowT) {
                ble.ensureConnected()
            } else {
                let left = max(1, (connectCoolUntil - nowT) / 1000)
                log("· 蓝牙连接冷却中（还差 \(left)s）→ 这次回前台先不重连")
                scheduleConnectAfterCool()
            }
            evaluate("回到前台")
        }
    }

    /// 进后台。只有「仅前台定位」这一档才真的停；
    /// 开了后台定位就必须让它继续跑，否则锁屏后判不了距离。
    func onBackground() {
        isBackground = true
        // Timer 进后台必被系统挂起，留着只会让人以为还在刷新
        stopAutoRefresh()
        // 2.25：兜底扫描同样是 Timer，进后台必然被挂起，一起停掉。
        // 后台真正的重连不靠 Timer，靠下面 ensureConnected 交给 CoreBluetooth 的
        // pending 连接（进后台/断开时都提交了，系统会在车机重新广播时替我们连上）。
        stopBackgroundScan()

        // 1.47：推送长连接在 App 被挂起后不可能存活，主动收掉比留个半死
        // 的 fd 好 —— 回前台由 onForeground 重新订阅。
        pushLink?.stop()
        pushLink = nil
        liveTimer?.invalidate()
        liveTimer = nil
        liveConn?.close()
        liveConn = nil

        // 后台第一件事：把这次连接请求交给系统。
        //
        // App 一旦被挂起，我们自己排的 asyncAfter / Timer 全都不跑 —— 只有已经交给
        // CoreBluetooth 的 **pending 连接** 会在后台替我们等车机重新广播。
        // 所以进后台时如果还没连上，必须补提交一次，否则断开之后就再也没人捞得回来。
        if running && !ble.isConnected {
            ble.ensureConnected()
            log("进后台：已提交一次后台连接请求")
        }

        // 争取几秒收尾时间：让上面那次 connect、日志落盘、小组件快照都真正写下去。
        // 少这一步，App 可能在被挂起前就把这次 connect 丢了。
        beginBgTask()

        if !store.locBg {
            loc.stop()
            geoActive = false
        }
    }

    /// 申请一小段后台执行时间做收尾，最多 5 秒主动归还。
    /// 不归还的话系统会一直记着这笔配额，反复进出后台容易被降权甚至直接杀掉。
    private func beginBgTask() {
        endBgTask()
        bgTask = UIApplication.shared.beginBackgroundTask(withName: "sxkc.bg.finish") { [weak self] in
            // 系统说「时间到了」，必须立刻还，否则会被强杀
            self?.endBgTask()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(5)) { [weak self] in
            self?.endBgTask()
        }
    }

    private func endBgTask() {
        guard bgTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(bgTask)
        bgTask = .invalid
    }

    // MARK: 日志

    func log(_ s: String) {
        let t = CarAPI.fmt("HH:mm:ss")
        let line = "\(t) \(s)"
        if Thread.isMainThread {
            append(line)
        } else {
            DispatchQueue.main.async { self.append(line) }
        }
    }

    private func append(_ line: String) {
        appendDisplay(line)
        // 落盘一份：App 被系统回收后，这是唯一能回溯的现场
        RunLog.shared.write(line)
    }

    /// 只进界面、不落盘。读回归档日志时用它，否则会把读出来的内容又写一遍，越滚越大。
    ///
    /// 1.53：上限 400 → 150。界面只渲染最后 60 行（见 `consoleCard`），
    /// 150 行足够「翻一下刚才发生了什么」，而数组越长，每一次追加触发的
    /// body 重算越贵。
    private func appendDisplay(_ line: String) {
        logs.append(line)
        if logs.count > 150 {
            logs.removeFirst(logs.count - 150)
        }
    }

    func clearLog() {
        logs.removeAll()
    }

    /// 诊断页「后台日志」：读出落盘内容
    func readRunLog() {
        let text = RunLog.shared.readAll()
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        if lines.isEmpty {
            log("· 还没有落盘日志")
            return
        }
        logs = Array(lines.suffix(150))
        log("· 已载入落盘日志 \(lines.count) 行（长期保留，只显示最后 150 行）")
    }

    /// 诊断页「删除落盘日志文件」
    func clearRunLog() {
        RunLog.shared.clear()
        log("· 落盘日志已清空")
    }

    // MARK: 使用日记（1.67）

    /// 生成给 AI 分析用的「使用日记」整份文本。
    ///
    /// 只读取当前状态与落盘日志，不发网络请求、不写文件（写文件由界面在点「分享」时做）。
    /// - Parameter span: 关键事件的天数：1 今天 / 7 近七天 / 30 近三十天 / 0 全部（长期不限）
    func diaryReport(span: Int) -> String {
        let now = Date()
        let info = Bundle.main.infoDictionary
        let v = (info?["CFBundleShortVersionString"] as? String) ?? "?"
        let b = (info?["CFBundleVersion"] as? String) ?? "?"
        let dev = UIDevice.current

        var h = ""
        h += "【五菱控车 · 使用日记（发给 AI 分析）】\n"
        h += "导出时间：\(CarAPI.fmt("yyyy-MM-dd HH:mm:ss", now))\n"
        h += "版本：v\(v) (\(b)) · \(AutoEngine.buildTag)\n"
        h += "手机：\(dev.model) · \(dev.systemName) \(dev.systemVersion)\n"
        h += "账号：\(accountText.isEmpty ? "未登录" : accountText)"
        if !devName.isEmpty { h += " · 车辆：\(devName)" }
        h += "\n"
        h += "状态：\(signedIn ? "已登录" : "未登录") · 自动模式\(running ? "开" : "关")"
        h += " · 蓝牙\(connected ? "已连接" : "未连接")"
        if connected { h += "（RSSI \(rssi) dBm）" }
        h += " · 通道：\(Logic.modeName(chMode))\n"
        let arm = (armedKnown || driveRunning) ? ((armed || driveLocked) ? "已锁车" : "未锁车") : "未知"
        let door = doorShown ? (doorAlert ? "有车门开着" : "车门全关") : "未知"
        // 2.25：诊断口径与界面新四态对齐 —— 已启动→Ready、行驶中→时速，避免排查时对不上。
        let veh: String
        if !vehStateShown {
            veh = "未知"
        } else if drivingNow {
            veh = "行驶中（\(liveSpeedKph) km/h）"
        } else if driveRunning {
            veh = "Ready"
        } else {
            veh = vehStateText
        }
        h += "车锁：\(arm) · 车门：\(door) · 车况：\(veh)\n"
        if let c = car {
            var f: [String] = []
            f.append("电压 " + (c.volt.isEmpty ? "—" : c.volt))
            f.append("温度 " + (c.temp.isEmpty ? "—" : c.temp))
            f.append("车速 \(liveSpeedKph) km/h")
            // 1.70：gsmol 是在线状态不是信号强度：1 在线 / 2 在线但到期 / 0 离线
            let gsm = c.gsmol == 1 ? "在线" : (c.gsmol == 2 ? "在线（到期）" : (c.gsmol == 0 ? "离线" : "—"))
            f.append("车机网络 " + gsm)
            f.append("方向 " + (c.dir >= 0 ? "\(c.dir)°" : "—"))
            f.append("车机最后上报 " + Diary.stamp(c.sdt))
            f.append("定位时间 " + Diary.stamp(c.tdt))
            h += "车况读数：" + f.joined(separator: " · ") + "\n"
        } else {
            h += "车况读数：尚未拿到云端状态\n"
        }
        if !distText.isEmpty { h += "距离：\(distText)\n" }
        if !placeText.isEmpty { h += "位置：\(placeText)\n" }
        if !whyText.isEmpty { h += "当前判断：\(whyText)\n" }
        if !lastResult.isEmpty { h += "最近操作结果：\(lastResult)\n" }
        if !refreshNote.isEmpty { h += "最近刷新结论：\(refreshNote)\n" }
        if !statsText.isEmpty { h += "开锁表现：\(statsText)\n" }
        if !washText.isEmpty { h += "洗车 / 代客：\(washText)\n" }
        h += "设置：门限 \(store.thr) dBm · 离开锁车 \(store.awaySeconds) 秒 · 自动模式总开关 \(store.autoOn ? "开" : "关")"
        h += " · 自动解锁 \(store.autoUnlock ? "开" : "关") · 自动锁车 \(store.autoLock ? "开" : "关")"
        h += " · 自锁后再开 \(selfUnlockOn ? "开" : "关")（等 \(Int(selfUnlockSec)) 秒）"
        h += " · 通知 \(store.notifyEnabled ? "开" : "关") · 电子围栏 \(fenceEnabled ? "开" : "关")\n"
        return Diary.report(header: h, rawText: RunLog.shared.readAll(),
                            recentDays: span, rawTail: 200)
    }

    // MARK: 诊断页

    func startDiagScan() {
        diagDevices.removeAll()
        diagServices.removeAll()
        diagScanning = true
        ble.startDiagScan()
    }

    func stopDiagScan() {
        diagScanning = false
        ble.stopDiagScan()
    }

    func connectDiag(_ d: DiagDevice) {
        diagScanning = false
        diagServices.removeAll()
        ble.connectManually(d.peripheral)
    }

    func diagControl(unlock: Bool) {
        ble.sendControlFrame(unlock: unlock)
    }

    func sendHex(_ s: String) {
        ble.sendRawHex(s)
    }

    func readBattery() {
        if let c = ble.chargerCharacteristic {
            ble.peripheral?.readValue(for: c)
        }
    }
}

/// 诊断页的一行设备
struct DiagDevice: Identifiable {
    let id: UUID
    let name: String
    let rssi: Int
    let hasCarSvc: Bool
    let peripheral: CBPeripheral
}

// MARK: - BleCentralDelegate

extension AutoEngine: BleCentralDelegate {

    func bleLog(_ b: BleCentral, _ s: String) {
        log(s)
    }

    func bleLink(_ b: BleCentral, _ s: String) {
        log("· \(s)")
    }

    func bleConnected(_ b: BleCentral, _ c: Bool) {
        connected = c
        if c {
            reconnectFails = 0
            nextReconnectAt = 0
            resetConnectBackoff()
            // 新连接还没读到 RSSI：先标成"没有新鲜值"，
            // 让 nearAssumeByLink 走"连上即视为在附近"那一支
            lastRssiAt = 0
            rssiSmooth = -127
            rssiPrevRaw = -127
            rssiPrevDelta = 0
            rssiTrendUp = false
            ble.readRssi(force: true)
            evaluate("蓝牙已连接")
            // 1.28：连上就开，不等 RSSI、不等状态帧。
            unlockOnConnect()
        } else {
            rssi = -127
            rssiSmooth = -127
            rssiPrevRaw = -127
            rssiPrevDelta = 0
            rssiTrendUp = false
            // 断开了，还在等的那次「连上即开」作废
            connectUnlockToken += 1
            // 断连之后门位就没有来源了，界面如实退回「未知」，
            // 不让上一次的「全关」一直挂在那里骗人
            doorShown = false
            doorAlert = false
            doorText = "车门：状态未知"
            handleLinkLost()
            if running {
                let d = Power.reconnectDelayMs(fails: max(1, reconnectFails),
                                               screenOn: screenOn, background: isBackground)
                nextReconnectAt = CarAPI.nowMs() + d
                reconnectFails = min(reconnectFails + 1, 6)
                log("已断开，\(d / 1000)s 后重连")
                // 两个动作缺一不可：
                // 1) 立刻提交一次 connect。App 被挂起后 DispatchQueue 的定时器一律不跑，
                //    只有「已经交给 CoreBluetooth 的连接请求」能在后台替我们等车机重新广播
                //    —— 这是 iOS 上唯一的自动重连手段。
                ble.ensureConnected()
                // 2) 前台再补一次定时重试。didFailToConnect 不会回调到这一层，
                //    只有上面那一次提交失败的话，就再也连不上了（原来日志里断开后就一直
                //    挂着，直到用户手动点一下才恢复，就是这个原因）。
                reconnectToken += 1
                let tk = reconnectToken
                DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(Int(d))) { [weak self] in
                    guard let self = self, self.reconnectToken == tk,
                          self.running, !self.ble.isConnected else { return }
                    self.nextReconnectAt = 0
                    self.ble.ensureConnected()
                    self.evaluate("重连重试")
                }
            }
        }
    }

    func bleRssi(_ b: BleCentral, _ r: Int) {
        rssi = r
        lastRssiValue = r
        lastRssiAt = CarAPI.nowMs()
        // 趋势用**原始值**判：两拍累计涨 2dB 以上才算走强（单拍 +1dB 是噪声）。
        // 平滑值在这里帮不上忙 —— 它正是那个慢 30 秒的东西。
        let delta = rssiPrevRaw > -120 ? r - rssiPrevRaw : 0
        rssiTrendUp = rssiPrevRaw > -120 && delta > 0 && (delta >= 2 || rssiPrevDelta > 0)
        rssiPrevDelta = delta
        rssiPrevRaw = r
        if rssiSmooth == -127 {
            rssiSmooth = r
        } else {
            rssiSmooth = (rssiSmooth * 3 + r) / 4
        }
        // 1.28：门槛判**原始值**，且把「差 4dB 但正在走强」也算进来。
        //
        // 原来卡平滑值 >= 门限，等于要求人在门口站半分钟等滤波收敛。
        // 现在只要这一拍读数到位、或趋势说明正在靠近，就立刻跑一次判定。
        guard running else { return }
        let thr = store.cfg.thr
        if armed, !st.unlockedThisVisit,
           r >= thr || (rssiTrendUp && r >= thr - Logic.TREND_SLACK_DB) {
            evaluate("信号转强")
        }
    }

    /// 状态帧原始 16 字节：门位在这里落定。
    ///
    /// `body[3]` 低 4 位非零 = 有车门开着，bit4 = 尾箱。
    /// 这型车机不区分具体哪一扇门（实测开任意一门，四个门位全置 1），
    /// 所以只维护一个布尔量，不做单门解析。
    /// 只在门位变化时打日志、刷界面 —— 状态帧 3 秒一帧，全打会把日志刷爆。
    func bleStatusBody(_ b: BleCentral, _ body: [UInt8]) {
        let open = Frame.anyDoorOpen(body)
        // 尾箱位（bit4）1.22 起不再采信，见 Frame.anyDoorOpen 的注释
        let trunk = false
        let now = CarAPI.nowMs()
        // 记一帧心跳：拿不到 RSSI 时，「15 秒内收到几帧」是唯一能反映距离的物理量
        frameTimes.append(now)
        if frameTimes.count > 40 { frameTimes.removeFirst(frameTimes.count - 40) }
        let wasFresh = doorKnown && (now - doorMs) < doorStaleMs
        let changed = !wasFresh || open != doorOpen || trunk != doorTrunk
        let doorWasOpen = doorKnown && doorOpen

        doorKnown = true
        doorOpen = open
        doorTrunk = trunk
        doorMs = now
        // 1.54：门真的被打开过 = 人上车了。自锁自动放行的额度还给他，
        // 之后「上车 → 下车关门 → 车自锁 → 想再拿东西」仍会有一次自动开。
        // 只是不能靠这个额度在车边无限「锁—开—锁—开」。
        if open, !doorWasOpen {
            st.flipUnlockUsed = false
        }
        // 1.32：开过门就说明人上车了，开锁守夜可以收工
        noteDoorForUnlockWatch(open)
        // 拿到门位了，"锁车前等门位"这件事就不用再等
        doorWaitUntil = 0

        // 1.30：同一个状态字节里还有电源位（0x08 ACC / 0x10 启动）。
        // 两位全 0 时不采信 —— 那可能是固件没填，此时硬报「熄火」比不报更误导。
        if body.count > 5 && (body[5] & 0x18) != 0 {
            bleAcc = (body[5] & 0x08) != 0
            bleEng = (body[5] & 0x10) != 0
            // 1.75/1.81：车速借用必须过新鲜度；取不取由 updateVehState 按「是否真的上电」决定。
            // 以前这里写成 `bleEng ? freshCloudSpeedKph() : 0`：READY 位没置 1、靠电压兜底
            // 判成已启动时，每帧都把车速清 0 → 车速大字 / 行驶中永远出不来。
            updateVehState(acc: bleAcc, eng: bleEng,
                           speedKph: freshCloudSpeedKph())
        }

        // 1.64：每帧都过一次变化检测（3 秒一帧，比云端快）；电源位全 0 时不当「熄火」用
        let armedNow = Frame.armedOfStatusBody(body)
        let pwrValid = body.count > 5 && (body[5] & 0x18) != 0
        trackChanges(src: "蓝牙", armed: armedNow, door: open,
                     acc: pwrValid ? bleAcc : nil, eng: pwrValid ? bleEng : nil)

        guard changed else { return }
        doorText = "车门：" + (open ? "有门开着" : "全关")
        doorShown = true
        doorAlert = open
        log("· 门位 \(Hex.of(body)) → \(open ? "有车门开着" : "四门全关")")
        if !open {
            Notify.shared.clearDoorBlocked()
        }
    }

    func bleArmed(_ b: BleCentral, _ a: Bool) {
        applyArmed(a)
        checkVerify(now: CarAPI.nowMs())
        // 2.12：蓝牙状态帧更新锁态也写缓存，冷启动恢复时不丢蓝牙路径的锁态
        cacheACarState()
        // 状态帧 3 秒一帧，这就是 iOS 版天然的心跳：车机在推帧说明就在旁边，
        // 顺手判一次「该不该开锁」。人车分离时没有帧，也就完全不跑 —— 无需定时器。
        if running {
            evaluate("状态帧")
        }
    }

    /// 此刻是否判定为「在车旁」。
    ///
    /// 1.25 起判据顺序反过来：**蓝牙优先**。这不是口味问题 —— 蓝牙连着的时候
    /// 定位是停掉的，`geoSt` 停在几小时前的旧值上，拿它判「近」会得出完全错误的结论。
    private func isNearNow() -> Bool {
        let now = CarAPI.nowMs()
        if ble.isConnected {
            let rssiFresh = lastRssiAt > 0 && (now - lastRssiAt) < Logic.RSSI_FRESH_MS
            return Logic.nearAssumeByLink(rssi: rssiSmooth, thr: store.cfg.thr,
                                          fresh: rssiFresh, frameCount: recentFrameCount(now))
        }
        let g = buildGeo(now, store.cfg, store.geoCfg)
        guard Geo.usable(g, store.geoCfg) else { return false }
        return !g.dist.isNaN && g.dist <= store.geoNearM && g.phoneAcc <= store.geoCfg.accNearM
    }

    /// 最近 15 秒收到几帧状态帧。
    ///
    /// 拿不到 RSSI 时（iOS 后台被限流），「连着」本身不能证明离得近——蓝牙穿墙也连着。
    /// 但丢包率能：在车边 3 秒一帧，15 秒该有 4~5 帧；隔一层楼板通常只剩 1~2 帧。
    private func recentFrameCount(_ now: Int64) -> Int {
        frameTimes.removeAll { now - $0 > Logic.FRAME_WINDOW_MS }
        return frameTimes.count
    }

    /// 改「车锁状态」的唯一入口。状态帧和网络查询都必须走这里，
    /// 否则两条路各改各的，自锁抑制就只在一半路径上生效——人站车旁车会被自己弹开。
    private func applyArmed(_ a: Bool) {
        let prev = armedKnown ? armed : a
        // 1.99：READY 原地（充电/等人，车没熄火）阶段，云端或蓝牙报「已锁」→ 记一笔。
        // 之后回到车边时，即使车机设防位（0x20）被固定清 0，也按「已锁」允许自动开锁。
        if a && driveRunning && !drivingNow && !driveUnlocked { readyAutoLocked = true }
        armed = a
        armedKnown = true
        lastArmedFrameAt = CarAPI.nowMs()
        let nowMs = CarAPI.nowMs()
        // 1.54：刚下发过开锁/锁车时的「已锁」是回声，不是车自己锁的。
        //
        // 竞速路径（96% 的开锁都走它）在受理后会把 `armed` 乐观地置成 false，
        // 真实状态帧一回来就构成一次 false→true 的假翻转。以前这里照单全收，
        // 记成「车辆刚上锁」→ 2 秒后放行 → 又开锁 → 又回声 …… 5 秒一轮死循环。
        // 这就是「站在车边一直锁车开锁反复」的直接成因。
        let lastCmdAt = max(lastUnlockAt, lastLockAt)
        let echo = lastCmdAt > 0 && (nowMs - lastCmdAt) < Logic.SELF_LOCK_ECHO_MS
        if Logic.suppressUnlockOnFlip(wasArmed: prev, nowArmed: a) {
            if echo {
                log("锁态回到已锁（指令回声 \(nowMs - lastCmdAt)ms 内）→ 不算车辆自锁，不自动放行")
            } else if driveRunning {
                // 1.78：启动 / 行驶中状态位翻成「已锁」= 车机自己的行车锁（或状态位抖动），
                // 绝不能排「自锁后再开」—— 否则行驶中会被自动解开，还一直显示未锁车。
                log("车辆已启动 / 行驶中上报「已锁」→ 不排自锁后自动开")
            } else {
                // 熄火下车关门，车辆自己上锁 → 绝不能下一拍又把它解开。
                // 1.22 起不再要求「此刻判近」：手机落在车里、蓝牙刚断过，都会让判近失败，
                // 而「车从没锁变已锁」本身就说明刚才有人在车边动过它。
                //
                // 1.26：记下翻转时刻。若人持续在车旁若干毫秒（`Logic.decide` 里判），
                // 就解除抑制 —— 否则下车拿个东西就再也拉不开门，这是最常见的罚站现场。
                // 1.51：那段等待从 20 秒压到 2 秒（`Logic.UNLOCK_SUPPRESS_MS`）。
                // 1.52：再记一份当时的信号强度，放行时比对方向 —— 正在走远的人
                // 信号会掉，不能被当成「要上车」。没新鲜读数就记 -127（无效）。
                // 1.54：这次放行每次到访只给一次额度（`St.flipUnlockUsed`）。
                let freshRssi = lastRssiAt > 0 && (nowMs - lastRssiAt) < Logic.RSSI_FRESH_MS
                st.flipRssi = (freshRssi && lastRssiValue > -120) ? lastRssiValue : -127
                st.unlockedThisVisit = true
                st.flipAt = nowMs
                geoSt.unlockedThisVisit = true
                let base = st.flipRssi > -120 ? "\(st.flipRssi)dBm" : "无读数"
                log("车辆刚上锁（人还在车旁或手机落在车里）→ \(store.selfUnlockSec) 秒后判断，信号没走弱才开一次（基准 \(base)）")
            }
        }
    }

    /// 1.68：10 秒连接超时。连续超时按 30 / 60 / 120 / 240 秒冷却，避免人在远处反复空等。
    /// 2.16：连续超时只拉长冷却，**绝不自动关闭自动模式**。
    ///
    /// 2.14 曾在这里「连续超时 3 次就 stop() 关自动模式」，本意是避免车不在附近时
    /// 后台无限重连被系统回收（闪退）。但 stop() 会持久化 autoOn=false，导致
    /// 用户回到车边后自动模式已经没了 —— 不自动连蓝牙、不自动开锁、上车不显示时速。
    /// 正确的做法是：后台重连频率降下来（最长冷却到 10 分钟），但 running/autoOn 保持不动，
    /// 人走回车边、蓝牙一连上，自动模式立刻恢复。手动点开锁/锁车始终不受影响。
    func bleConnectTimedOut(_ b: BleCentral) {
        let now = CarAPI.nowMs()
        connectTimeoutStreak += 1
        let cool: Int64
        switch connectTimeoutStreak {
        case 1: cool = 30_000
        case 2: cool = 60_000
        case 3: cool = 120_000
        default: cool = 240_000
        }
        connectCoolUntil = now + cool
        log("· 连续第 \(connectTimeoutStreak) 次连接超时 → 自动重连冷却 \(cool / 1000) 秒（手动操作不受限）")
        // 2.16：连续超时只把冷却拉到最长一档，绝不关自动模式。这样既避免后台高频重连
        // 导致的闪退，又保住「回到车边蓝牙一连上就自动开锁 / 主动连蓝牙 / 显示时速」。
        if running && !ble.busy && connectTimeoutStreak >= 3 {
            connectCoolUntil = now + 600_000
            log("· 连续 \(connectTimeoutStreak) 次超时 → 自动重连进入长冷却（10 分钟试一次），自动模式保持开启")
        }
    }

    func bleDone(_ b: BleCentral, ok: Bool, msg: String) {
        // 竞速里的蓝牙那一路：结果交给竞速判定，不再走「失败就转网络」的老逻辑
        if raceBlePending {
            raceBlePending = false
            log((ok ? "✓ " : "✗ ") + msg)
            raceArrive(id: raceId, ch: Logic.CH_BLE, ok: ok, msg: msg)
            return
        }
        // 1.53：蓝牙先被判了「超时没回执」，之后才回来的成功仍然算数。
        // 这一步必须补 —— 否则车明明开了，12 秒后的 `raceTimeout` 还会
        // 再记一笔失败，统计里的「失败 16 次」就有一部分是这么冤枉来的。
        if raceActive, ok {
            log("✓ 蓝牙迟到回执（已过判负时限）→ 按成功收下")
            raceActive = false
            raceWinner = Logic.CH_BLE
            applyRaceSuccess(unlock: raceUnlock, ch: Logic.CH_BLE,
                             ms: CarAPI.nowMs() - raceT0, auto: raceAuto)
            return
        }
        let wasActing = acting
        // 1.53：收尾统一走 endAction()，否则排队的手动点击在这一路上永远等不到补发。
        // 「蓝牙失败 → 转网络」那一条要保持 acting = true，所以它不走 endAction。
        if ok {
            endAction()
            Haptic.ok()
            lastResult = "✓ " + msg
            if wasActing && pendingChannel == Logic.CH_BLE {
                markDone(unlock: pendingUnlock, channel: Logic.CH_BLE)
            }
        } else {
            if wasActing && pendingChannel == Logic.CH_BLE {
                if store.chMode == Logic.MODE_BLE {
                    endAction()
                    clearManualDedupe()
                    Haptic.fail()
                    log("✗ 蓝牙失败（\(msg)）· 仅蓝牙模式：不转网络，这一笔放弃")
                    Stats.noteFail("蓝牙 \(msg)")
                    lastResult = "✗ " + msg
                    if pendingUnlock { clearVisitOnUnlockFail() } else { noteLockFailed(msg) }
                } else if fallbackRound < 1 {
                    fallbackRound += 1
                    log("蓝牙失败（\(msg)），自动转网络")
                    pendingChannel = Logic.CH_NET
                    acting = true
                    netPerform(unlock: pendingUnlock)
                } else {
                    let want = pendingUnlock
                    let man = pendingManual
                    endAction()
                    clearManualDedupe()
                    // 1.68：车机回 38（忙）→ 稍后自动重试，不当成最终失败
                    if msg.contains("车机返回 38"), busy38Retries < 2 {
                        busy38Retries += 1
                        let attempt = busy38Retries
                        log("· 车机正忙（返回 38）→ 0.9 秒后自动重试（第 \(attempt)/2 次）")
                        lastResult = "车机正忙，正在重试"
                        scheduleBusyRetry(unlock: want, manual: man, attempt: attempt)
                    } else {
                        busy38Retries = 0
                        Haptic.fail()
                        log("✗ 蓝牙失败（\(msg)），两条通道都试过了")
                        Stats.noteFail("蓝牙 \(msg)")
                        lastResult = "✗ " + msg
                        if want { clearVisitOnUnlockFail() } else { noteLockFailed(msg) }
                    }
                }
            } else {
                acting = false
                lastResult = "✗ " + msg
            }
        }
    }

    func bleDiscovered(_ b: BleCentral, _ p: CBPeripheral, rssi: Int, adv: [String: Any]) {
        guard diagScanning || b.diagMode else { return }
        let svcs = (adv[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID]) ?? []
        let has = svcs.contains(BleCentral.svcCar)
        let name = p.name ?? (adv[CBAdvertisementDataLocalNameKey] as? String) ?? ""
        let d = DiagDevice(id: p.identifier, name: name, rssi: rssi, hasCarSvc: has, peripheral: p)
        if let i = diagDevices.firstIndex(where: { $0.id == d.id }) {
            diagDevices[i] = d
        } else {
            diagDevices.append(d)
        }
        diagDevices.sort { $0.rssi > $1.rssi }
    }

    func bleServices(_ b: BleCentral, _ services: [CBService]) {
        diagServices = services.map { "\($0.uuid.uuidString)" }
    }
}


// ==========================================================================
//  SXKC/UI/Theme.swift  ——  配色与小组件
// ==========================================================================

/// 日夜皮肤：跟随系统 / 日间 / 夜间。
///
/// 主题值存在 UserDefaults（`StoreKey.theme`），App 根部用 `.preferredColorScheme` 切换；
/// `UI.*` 里的颜色全部是动态色（UIColor 动态提供者），同一套语义名会自动跟随当前配色。
///
/// 1.60 极简重排：整套色板换成「中性灰 + 单一点缀蓝」。
/// 日间不再用蓝灰底，而是更中性的 #F5F5F7；卡片不加投影、只用极细描边；
/// 语义色（绿 / 橙 / 红）只用于状态圆点、文字与小图标，不再铺大色块。
enum ThemeMode: String, CaseIterable, Identifiable {
    case system, light, dark
    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: return "跟随系统"
        case .light:  return "日间"
        case .dark:   return "夜间"
        }
    }

    var icon: String {
        switch self {
        case .system: return "circle.lefthalf.fill"
        case .light:  return "sun.max.fill"
        case .dark:   return "moon.fill"
        }
    }

    var scheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light:  return .light
        case .dark:   return .dark
        }
    }

    static var current: ThemeMode {
        return ThemeMode(rawValue: Store.shared.str(StoreKey.theme)) ?? .system
    }
}

/// 1.66：所有页面与弹层都套同一个皮肤。
///
/// `fullScreenCover` / `sheet` 都是新的呈现，不会自动继承上一层挂的
/// `.preferredColorScheme`；系统控件（Picker、Toggle、Alert、ActionSheet）与状态栏
/// 的亮暗由各自所在呈现的配色决定，所以每个被呈现页面的根视图都要再挂一次。
/// 同时 Info.plist 里已去掉写死的 `UIUserInterfaceStyle: Dark` 与白色状态栏，
/// 「跟随系统」才会真正跟随手机设置。
struct AppThemeModifier: ViewModifier {
    @AppStorage(StoreKey.theme) private var themeMode = ThemeMode.system.rawValue

    func body(content: Content) -> some View {
        content.preferredColorScheme((ThemeMode(rawValue: themeMode) ?? .system).scheme)
    }
}

extension View {
    func appTheme() -> some View {
        return modifier(AppThemeModifier())
    }
}

/// 极简底色与墨色文字。夜间为近黑底，日间为中性浅灰底。
enum UI {
    private static func dyn(_ light: UIColor, _ dark: UIColor) -> Color {
        return Color(UIColor { trait in
            trait.userInterfaceStyle == .dark ? dark : light
        })
    }

    private static func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> UIColor {
        return UIColor(red: r / 255, green: g / 255, blue: b / 255, alpha: a)
    }

    // 1.60：中性灰底 + 白卡片 + 近黑墨字 + 单一蓝强调。
    static let bg     = dyn(rgb(245, 245, 247), rgb(10, 11, 13))
    static let card   = dyn(UIColor.white,      rgb(21, 23, 27))
    static let cardHi = dyn(rgb(236, 236, 239), rgb(31, 34, 40))
    static let line   = dyn(rgb(0, 0, 0, 0.075), UIColor(white: 1, alpha: 0.085))
    static let text   = dyn(rgb(16, 17, 20),    rgb(242, 243, 245))
    static let dim    = dyn(rgb(110, 110, 115), UIColor(white: 1, alpha: 0.52))
    static let accent = dyn(rgb(10, 108, 255),  rgb(10, 132, 255))
    static let warn   = dyn(rgb(180, 83, 9),    rgb(255, 159, 10))
    static let ok     = dyn(rgb(30, 142, 78),   rgb(48, 209, 88))
    static let bad    = dyn(rgb(215, 0, 21),    rgb(255, 69, 58))
    /// 2.32：充电快充指示橙（区别于 warn 黄，避免快充被误认成「异常/警告」）。
    static let orange = dyn(rgb(230, 120, 20),  rgb(255, 150, 30))
    /// 1.60 起卡片不再投影（保留常量以免旧页面引用报错）。
    static let shadow = dyn(rgb(0, 0, 0, 0),    rgb(0, 0, 0, 0))
}

/// 卡片：细描边、无投影、16 圆角。
struct Card<Content: View>: View {
    var padding: CGFloat = 16
    let content: Content

    init(padding: CGFloat = 16, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(UI.card)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(UI.line, lineWidth: 1)
            )
    }
}

/// 分组小标题：放在卡片外，加宽字距。
struct SectionTitle: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.system(size: 11, weight: .semibold))
            .foregroundColor(UI.dim)
            .tracking(1.1)
    }
}

/// 触感反馈。
enum Haptic {
    static func tap() {
        let g = UIImpactFeedbackGenerator(style: .medium)
        g.prepare()
        g.impactOccurred()
    }
    static func ok() {
        UINotificationFeedbackGenerator().notificationOccurred(.success)
    }
    static func fail() {
        UINotificationFeedbackGenerator().notificationOccurred(.warning)
    }
}

/// 按下就缩小一点。`animation(_:)` 单参数写法兼容 iOS 14。
struct PressableStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .opacity(configuration.isPressed ? 0.88 : 1)
            .animation(.easeOut(duration: 0.12))
    }
}

/// 1.69：自绘极简锁形图标（细线 + 圆角 + 小锁孔），比 SF Symbol 实心锁更轻、更统一。
///
/// 在 24×24 网格里画：锁体 14×9.8 圆角矩形，锁梁为半圆弧 + 两条腿，锁孔一枚小圆点。
/// `open == true` 时锁梁右腿抬起留出缺口，表达「已打开」。
struct LockGlyph: View {
    var open: Bool
    var size: CGFloat = 21
    /// 线宽（按 24 网格计），默认 2.1 → 在 21pt 上约 1.8pt，和系统细线图标接近。
    var weight: CGFloat = 2.1

    var body: some View {
        ZStack {
            PadlockGlyph(open: open)
                .stroke(style: StrokeStyle(lineWidth: weight * size / 24.0,
                                           lineCap: .round, lineJoin: .round))
            if !open {
                PadlockKeyhole()
                    .fill()
            }
        }
        .frame(width: size, height: size)
    }
}

/// 2.51：开锁/锁车主按钮图标重绘（网络开锁锁芯状态）。
/// - 锁车：锁梁两端插入锁体（闭合），锁体中央有实心圆点锁孔 → 明显「锁」；
/// - 开锁：锁梁右端脱离锁体、向右上方大幅张开 → 明显「开」。
/// 锁体 x=5.5 宽 13（圆角方形），锁梁向右上拱起，比旧版「锁梁只翘起一端」差别大得多。
struct PadlockGlyph: Shape {
    var open: Bool

    func path(in rect: CGRect) -> Path {
        let s = min(rect.width, rect.height) / 24.0
        let ox = rect.midX - 12.0 * s
        let oy = rect.midY - 12.0 * s
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            return CGPoint(x: ox + x * s, y: oy + y * s)
        }
        var p = Path()
        // 锁体（圆角方形，居中略偏下）
        let body = CGRect(x: ox + 5.5 * s, y: oy + 11.0 * s, width: 13.0 * s, height: 9.5 * s)
        p.addRoundedRect(in: body, cornerSize: CGSize(width: 2.8 * s, height: 2.8 * s))
        // 锁梁
        if open {
            // 开锁：锁梁右端脱离锁体、向右上方大幅张开
            p.move(to: pt(7.0, 11.0))
            p.addLine(to: pt(7.0, 7.0))
            p.addArc(center: pt(11.5, 7.0), radius: 4.5 * s,
                     startAngle: .degrees(180), endAngle: .degrees(310), clockwise: false)
        } else {
            // 锁车：锁梁两端都插入锁体（闭合）
            p.move(to: pt(7.0, 11.0))
            p.addLine(to: pt(7.0, 7.0))
            p.addArc(center: pt(11.5, 7.0), radius: 4.5 * s,
                     startAngle: .degrees(180), endAngle: .degrees(0), clockwise: false)
            p.addLine(to: pt(16.0, 11.0))
        }
        return p
    }
}

/// 锁孔：锁体中央的实心圆点，只在锁车（闭合）时显示，进一步强化「已锁」语义。
struct PadlockKeyhole: Shape {
    func path(in rect: CGRect) -> Path {
        let s = min(rect.width, rect.height) / 24.0
        let ox = rect.midX - 12.0 * s
        let oy = rect.midY - 12.0 * s
        let cx = ox + 12.0 * s
        let cy = oy + 15.6 * s
        let r = 1.5 * s
        return Path(ellipseIn: CGRect(x: cx - r, y: cy - r, width: r * 2, height: r * 2))
    }
}

/// 主操作按钮（1.69 精修）：去掉渐变与投影，用细线自绘锁形图标 + 更松的字距。
///
/// - 主按钮（开锁）：实心点缀蓝，白色文字与图标
/// - 次按钮（锁车）：纸白底 + 1px 细描边 + 墨色文字与图标（暗色下是深灰卡片 + 细描边）
struct BigButton: View {
    enum Kind { case primary, neutral, danger }

    let title: String
    let icon: String
    var kind: Kind = .primary
    var enabled: Bool = true
    /// 这一笔正在执行：只在文字旁转个小圈，不整块置灰。
    var busy: Bool = false
    /// 1.69：传 true / false 就用自绘锁形图标（true 开锁、false 闭锁），忽略 `icon`
    var lockOpen: Bool? = nil
    let action: () -> Void

    private var fg: Color {
        switch kind {
        case .primary: return Color.white
        case .danger:  return UI.bad
        case .neutral: return UI.text
        }
    }
    private var bg: Color {
        switch kind {
        case .primary: return UI.accent
        case .danger:  return UI.card
        case .neutral: return UI.card
        }
    }
    private var stroke: Color {
        switch kind {
        case .danger:  return UI.bad
        case .neutral: return UI.line
        case .primary: return Color.clear
        }
    }

    var body: some View {
        Button(action: {
            Haptic.tap()
            action()
        }) {
            HStack(spacing: 9) {
                if busy {
                    ProgressView()
                        .progressViewStyle(CircularProgressViewStyle(tint: fg))
                        .scaleEffect(0.68)
                        .frame(width: 21, height: 21)
                } else if let open = lockOpen {
                    LockGlyph(open: open, size: 24)
                        .foregroundColor(fg)
                } else if !icon.isEmpty {
                    Image(systemName: icon)
                        .font(.system(size: 18, weight: .semibold))
                        .frame(width: 24, height: 24)
                }
                Text(title)
                    .font(.system(size: 18, weight: .semibold))
                    .tracking(0.6)
            }
            .foregroundColor(fg)
            .frame(maxWidth: .infinity)
            .frame(height: 58)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(bg)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(stroke, lineWidth: 1)
            )
            .opacity(enabled ? 1 : 0.4)
        }
        .buttonStyle(PressableStyle())
        .disabled(!enabled)
    }
}

/// 次要操作：浅底圆角按钮（洗车页、设置子页用）。
struct PillButton: View {
    let title: String
    let icon: String
    let color: Color
    var enabled: Bool = true
    let action: () -> Void

    var body: some View {
        Button(action: {
            Haptic.tap()
            action()
        }) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 13, weight: .semibold))
                Text(title)
                    .font(.system(size: 14, weight: .semibold))
            }
            .foregroundColor(enabled ? color : UI.dim.opacity(0.6))
            .frame(maxWidth: .infinity)
            .frame(height: 44)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(enabled ? color.opacity(0.10) : UI.cardHi)
            )
        }
        .buttonStyle(PressableStyle())
        .disabled(!enabled)
    }
}

/// 描边的小按钮（诊断页用）：中性浅底 + 细描边，文字用语义色。
struct GhostButton: View {
    let title: String
    let color: Color
    var enabled: Bool = true
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 14, weight: .medium))
                .foregroundColor(enabled ? color : UI.dim.opacity(0.45))
                .frame(maxWidth: .infinity)
                .frame(height: 42)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(UI.cardHi)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(UI.line, lineWidth: 1)
                )
        }
        .buttonStyle(PressableStyle())
        .disabled(!enabled)
    }
}

/// 带数值滑条
struct SliderRow: View {
    let title: String
    let unit: String
    @Binding var value: Double
    let range: ClosedRange<Double>
    let step: Double
    let hint: String

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(title).font(.system(size: 14, weight: .medium)).foregroundColor(UI.text)
                Spacer()
                Text("\(Int(value))\(unit)")
                    .font(.system(size: 13, weight: .semibold, design: .monospaced))
                    .foregroundColor(UI.accent)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(UI.cardHi))
            }
            Slider(value: $value, in: range, step: step)
                .accentColor(UI.accent)
            Text(hint)
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// 带说明的开关行（上下留白，配合分隔线放进卡片）
struct ToggleRow: View {
    let title: String
    let hint: String
    @Binding var isOn: Bool

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(UI.text)
                Text(hint)
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 4)
            Toggle("", isOn: $isOn)
                .labelsHidden()
                .toggleStyle(SwitchToggleStyle(tint: UI.accent))
        }
        .padding(.vertical, 12)
    }
}

/// 设置页入口行（1.60）：去掉彩色图标底块，只留一枚灰色线性图标。
struct NavRow: View {
    let icon: String
    let title: String
    var value: String = ""

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 15, weight: .regular))
                .foregroundColor(UI.dim)
                .frame(width: 20)
            Text(title)
                .font(.system(size: 15, weight: .regular))
                .foregroundColor(UI.text)
            Spacer(minLength: 8)
            if !value.isEmpty {
                Text(value)
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
                    .lineLimit(1)
            }
            Image(systemName: "chevron.right")
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(UI.dim.opacity(0.55))
        }
        .padding(.vertical, 13)
        .contentShape(Rectangle())
    }
}


// ==========================================================================
//  SXKC/UI/AppLogo.swift  ——  内嵌的车辆 LOGO
// ==========================================================================

/// App 界面里的车辆 LOGO（导航栏、登录页、页脚都用它）。
///
/// 为什么内嵌 base64，而不是放进 Assets.xcassets：
/// App 图标（AppIcon）必须走 asset catalog，这是系统硬要求；但界面里这个
/// 小徽章不必。走内嵌可以少建一个 imageset 目录、少传 4 个文件，
/// 代价只有 16KB —— UIImage 是懒解码的，不绘制就不占内存。
///
/// 用多行字面量而不是 `"a" + "b" + ...`：两百多段相加会超过 Swift 类型检查的
/// 表达式复杂度上限，直接报 "expression was too complex"。
/// 换行交给 `ignoreUnknownCharacters` 去忽略。
///
/// 图案由 `资源/icon_gen.py` 从实拍车图生成（深色渐变圆角底 + 车模），
/// 想换车图就改那个脚本重新跑一遍。
enum AppLogo {

    /// 192×192 PNG（base64）
    private static let b64 = """
    iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAYAAABS3GwHAAA+GUlEQVR42u29e3Qb930n+vmBADHAzPCBBx+SKIKSLUsmaVsW
    /crWImWniWXL2SSWku1NmtjtPftHHm12T+/Ze/fcrexszz3b2sn6Jk53N13Xdty0m8pufG3HbVKnIp02jmXSsk3qbZoDURJB
    AgOCmBlgQBKY+wfwG84MBiRIkdSD8z1HhyLxGvzm832/CNaRDh8+7HriiScKxr/VtXTX8z03abf7Azf4/H6omcwWAKj1eusy
    mexWOHTNk9/vOz+by6Vrvd66XC53UpEzzBmXOiINniHp2PDMUhhZSyLr8imaRkCIRn/t7NnfvG1b22YCbAGA+XyhS5bl7fl8
    oSGbVXcCwNx8fpcDneuHPO6aUwDg8zGnGa/3vNvtlmvcNVl3jWtEljOJySlx9MTg309aRKYLWFtmIOt1AJ09+5s3tbYEfT7P
    DfP5QtfMTHqPuIPs9wzJjAOPjUtzezi15WPXS36WPU2ZYfx8bPrcyJun1oMRyFpLfCrt8/nCAzk1F55OzXzKke4OVdISjQ31
    v/Ay3vismjk9JSbHPvxNcgQ4NneNaACNAEXg33L3A7sjW7e2UWmflpTPObfYoWqpjmd/Wl9fN+SucY0I58+Pf/ibfzhechJc
    WEUfYdU1QFvnJ5t3d267ywG+Q6vFCBzLnszP545Ho1OnFkyj1TGLalYhtuMCBjQA2PvAF+5s29R8cDo1sz+eSH49NzvnmDoO
    XRblZud2SbKyt6bG7dm0ubm+LtAa0mqb0vL0i+nDhw+7BgYGtCumATRNI4QQjUp9Rcnum0ok/9C5bQ6tpY9AkBej0amXz428
    eUoDCAG0K8AARXv/lrsf2L1l85b9jrnj0Hr7B5OxiVND//Kzn14xDXDfg1/+BONj+mKxqS85kR2H1lsbhEPBv8vI09kPToz+
    oJhQW75fsCIfoK6lu/7e3k8+BOLaPxGL/8dCQQs7t8Sh9aRCQQtLsrK3rq5hOBxgO2ddwVF5+sW00SddEwaoa+mu79t7T29a
    zvxuMpV+1LkVDl1JUjLZu1mWu9RYV7tFZ4LDh12o0jmuWRH409LB1Iz8Ref4HboaKKvmbqn1+mZCDUzzrCs4Kv/0xfTqagBN
    I3X/4+/q+/be0ysmU191wO8QrsJwqYkJpselal7nQhUVnCBEu3NP9/1iMvVVJ9Lj0NVKaUn5XI3Ht/PGSPjRupbu+stngFJp
    6n0PfvkTGmrudcDv0NVO4nT6y7UMH761c/vXdQG+IhOoVHNxy90P7A4EAr89EYv/R+d4HbpWHONgMDhUH9zM/82Lf3Hq0KFD
    NSdPntSWxwADA1pb5yebb9y29Qux2NSXnFCnQ9cSqWou0NLSMuGrb5KP/uLVS5XCo66K0h/A7s5td83MpPc4SS6HrjWam8/v
    mplJ76lnmf1Ff+BxrTofoGT67H3gC3cqSnafY/c7dC07xbUMH955Q+s3AKIdOnSoZmkTqGT6tG1qPujY/Q5dD/5AIBAednub
    zv+q//Upa5LMVRbyNJg+zvE5dF34A7nc1pZm7nNLOMGHXQMDTxQ6e/Y319XxD8QTya87R+cQrpMkWV1dw3Cgqc0/8eJfnAIO
    1QDFqJBBAxSdhO3b2u6auDTe4xybQ9ebFmhsqO8sOsRH8jYmENE6e/Y3z+cLXfMF92edI3PoenOINdQEI5HN2wCAOsQuY9hz
    27a2zY70d+h61gL1LLMfAI787d8WFhjgiaLtn88XHnCkv0PXe1j0lrsf2A1CNBw+7HLRyM+m1pagE/lxaCNoAdbv3Q4Ah06e
    JK7HH39CAwCfz3MDHUvokEPXK2Wz6k7Wx+6sa+muP3LkSN5FCLQtN96yaz5f6HJKHhzCBiiRMDrDLgDYtXMPccwfhzaSGeSp
    qYnoDMD4PIxj/ji0kcygxob6TgBw1bV01xNgi2P+OLSRzCAAuLHrk7tcbVu2MBlFvsU5Foc2EmmoCfo4N+Patq1t8+x8ocM5
    Eoc2oh/gAgApPd3oHIlDG4kyygzxM55dLgJsIS7vTc6ROLSRiLi8N3kZv8vl7ONyaCOTyzkCh7CBE2Ku+XyhyzkOhzasBphV
    M44WcGhj+gHIi66GQFBwjsKhDasBUkkx4hyDQxuV3M4RrA0xfn5VN3CqGUlzTtWJAjnkkKMBrifJr2YkrZrXGJ/jaAOHAa4L
    M6da8C/1uQ5DOAxwzdn2akbSdm5vJaKkQZKVVbsmhxkcBrjqHVoAWC3wO8zgOMFrCvy1AH+klQMAxKdi2rV4/Y4GcKT9ZYGf
    Sv71AqejFRwNcNWA/0Iiv+pmz9X0HR0NcA3TSqMyywH//Fx2Ta7biQ45DHBVSka3x4ctoZqK4Hd7fFW9z2KMw9U3EZ/XVaZZ
    jN/J7fGZ3sNhDocB1gT8VqBtCdVAlLRFwCet6HrdHh98XheCPMFMMoaJKU2rzYu232O2Jqi1NspkGkXnu9ErA15CpnPchi+9
    cDvAXz7A7aTzAmAkMH6e8BwL99wkTo8umCdUG3iZIAEAL9usv0dzw8L71bjd8Hm9aGEDmPfXwJ3JI6Ykkc3lkJ+fx7nR8zg9
    OqHN5kUS/aigA7WWdemAr82LZLYmqD82Gp3SgCkAQBJAA+siQMLEJNWczfXGGG4H/NWDXp6Z0gAJmXRcf6yBdREXH8GOrXUk
    FAyiq7sbUwkRr7zxL9q3vvYlkp+fJwDQ3h5BjceNcDAIhvGV3rd8RRvjZcr+JssK3J4aMF4G0WgU3/z617Cjo4NEIrcgEomQ
    YCgEluXAMD7UeNzIz80TVc0CAAEARZEhywrGL1xAfn4e5y9OIqfm9GiUEdT0u2XScRPQG1gXWYxJrlXGcDvgr6YCU0JtXiQM
    HyFbQwSRyC0IBkPgeQ7BUAhNLa0IB4PgeA6Ml8G3Hz+MHVvryJbNW9DS0mx6T0VRoCjVR4Eyqgo/U2SK/qNHEQqH8f0f/Dk6
    O282MYiaUyFLsr2PULouIyUSC9I/LookPzcPUYzrjDI1cQnJtGpikknhPcIH2jRZngHH1SOTjmtFTQKgJnhNlmm4HeBXBv7O
    7a3kxu1b0drSjK3tEUQiEV16LyxkzpqALUkyevftQyTSgYyqIhabRI1necfsZxgd+OFgELHYJH74P/4bHjl4EL29feA4FoIQ
    hSAIYBgfeL5oy7Msa/t+k7HJRT8vHCyClzLrXXfdVfacWGySRKMCcmqWCIIAWZKQTKsQJmSoGUmzag7KGLVAmeZwGABXLsy5
    GDPQx2/tjJC9/+ouNDc3IxKJmKR3rAQmCnwAOlPUeNzgeU4HpJ9hAMb+WiqB1fg4w/igqll856k/w6OPPYbe3r6iJugfAADs
    3LkLHMcahj2pJZ8kb2Z8xlfBtKuBLMn65xi/p5V4ntMZY2+vWaNJkkyM2mMsehFnxkT9PCeF9wgA8IE2/fz9dWGHAa4mTUCL
    0x749H3YtXOn9QbrUrzG44afYXSQVzJbKOXn5k3goja5kbJq0bnNWZ7n53i88fpruOueT+jgP3XmDBjGh66uTltzxg70bk+N
    zhSqmoWiKEUGVBfAbnw+Z/huxtdVYhDK9CzL6kzCMD6IYoJIkoyzZ06hpDXImCBgNDqlJePjAIBAuM1hgKsF/F/+3w6B5XkI
    wpjJvqbAlEo2tqwU/yZLCyHMhCguBDYlc2hzOsehIAnLvtaUUtC2tzeRL3/py7qNr0gSenp6SjvN+zE0OIjzF+MozJVL7VAw
    CI7nTf5KJNIBlmUXmMBO4quLX1cwGKpoBhqZpL29HQBw9913mnyVydgkEYQxDA0O4q3BMagZSVOzCmF8rOYwwBXwAaitf2Jk
    BFED+CmoKaCnc5ytGbW0oyfpTmK11NpICJAgjz72GDiOhZpTIQgCIpEI1JyKZ//nszhz+hRu2rkLu2/ZVaaRJElGNpdDRpYQ
    FcaQEEVIkgQxkcCjjz2GvSWNUslptpP8lEQxYWvOGc06RVEQjUbBsqxJQzGMD80tzWhvb0dvbx++llMxMjxCToyM4Kc/f5ek
    xBjWkxHcGx38jV4ZWzd3IKdmkVOz4HjeAATeHI6UJAAhAgBjggCgqBEmMhSwq0diIoFIRwf27LnD5MiGQiH84Ac/gBifwiMH
    D9r4DlyZKVQKjaLG48Y/vfkmnn7mWW3HTbuINUIFAIIg4MTIiK4xihI/rJs4i2mASv5D2XPV4veh77dz5y50dXehb98+vPDc
    X+LXx8ccDbBe0Z+OSMRkIgBAJGI/LDseL0Y6ToyMYHBwEMFQCDzPoz7AkplkDGJJ0tH3sSPewFRWU8lq/nz6gf2ESv94PI6e
    nh4MDPTjzOlTeOTgQciyUkyaMd6K/gX9nWU5QAUOHDiAf/znk2Ro8F188Xf+jQm0iqLgjddfK/5/VkNWSpqulV67nWnFshzC
    4bBuXlVDxs+lGuRr3/gmlO9+j7wzeGJdNIF7I4M/0sqhPdIBnufgLTmBlcAPAOFwWHf6enp6MDg4iL6+fejs6sKJkRG8/NIR
    3VRq9MplEt34E5ZSBWPmtjYvku3tTYQ6vpOxSYTDYag5FS+/9BL6+vpM75OfnzdFg+zBtnA9t98UMpl6GVVFc0szBEFAV3c3
    9vTcYXpMkST99WIiAUmSIYoJRIUxJNMqCnMKJEnCdI7DVw7uw97ePlsmMP7NGgWjYWSWZfHgp+/DBycEzdEAa1jluTVEsPOm
    bfrvzc3NOsAXi+zk5+axp+cO7Om5A+2RDvT3HzWFPgEUHV7vghaYmNa0T+3bRyKRiO5IU/u85EiTZLoVhTmFSJKE0WhBe/Sx
    h8uk/wvPP49QsNyXoOabl/GVaYRqaX4ur0eCqKazM62MGWcAUAxa7K2Bfjz9zLParq5uEg4GTRGmoaF3MTQ4CD/HFxm2xAA8
    z2HHTbvQ0tKsM0Ek0oFwUwtZ64ahDcEAduBv9MqIRLrh8xaBsrU9UjX4KUBYngfPcxATCTz/3HO2NnwwFMLEtKa1NhKypxS5
    Wcw8YlkObw30Yzo3RvZapH8ikcDQ0CBu7iqWWtBrN4YiabQqI0u2nyUbqkUToqg7ujTTbGRiRZHL/IkFJzhu+/e9vX3oP3qU
    HHv7bTxy8JBJ4gtjxSiYz+uFPD+vO9JRYQzvDH2IBz99Hzo7u/TXbAozGI+ufWRoQ+YB6gMt8DI+yIqCrq7OiuC3At/o7PkZ
    BoIgIKUUtAbWRehPY/hyYrpYodkR6anSJpbRf/QoHjl4CJFIOxKiaJL+1NzJqVlkZEmXphVjTyVts1jOgn5PVq2+T4EyhtXf
    AIBIRweiwlhZnRPPcyazyxhCZmsJ3vj5P+nmJ8uy6GjfjHcGTzgm0Gr7AFtDBFs3h5FTs4hEIrY2vxH4agVgxONx7OnpwfDw
    MJmY1rQGVtTBr5cBVChPrkRDg4MAgIcOHIAsK5AlGeFwGLKsoL//KDoiEYjxKT1CRSU9NYP8HF+mGWRFgSgm9MgNZQo7B5xl
    WUiSbCv9jWCvpBmog2zULoqimJJsN5Wy10Zf4vzFOGaSMQjCmK4FIpGI4wSvNjV6ZYSCET2UZ3T2KPDtpP1ikvDr3/gmAJAf
    vfA8hLExNLAuoocPQyGIiURZOLUSGaW/LBfLLrq6OvF3L78EAEimi4xpl/SizrxVAxgTdsFgCNlcTs9v0O9ITSAjUO2k+1KP
    0b/bMVcwFEIyrYLjWGTVnK4VQiXtO5yMQRgT0NnZpTOS4wSvgvQ3+gDGEGRnV1fV0n4pILAst2hI0xo3r0b6JxIJ8DwHWVYw
    MjwMnuf1aAsAuDwLUZRAHWOS7kazg9racoXrYxif7nxyJWdeTCTgZXxlpRlLEY2kTUxrmqpmiVVYFOaUsigY1VzTOc6UYAuH
    w9i5vZW8P/LRmmqCDWMCNXpl+Ph2KLMa9uzchXA4jHg8XlYIVm0o0fr3iWlNqy3V31tDnDzPLWkK/eKtD0uRoqL0j4siOiLt
    euGbVbKatQBT0QeQJQkJUYSPD4ArMYIkSZiY1jTYXK8dIy1F1ufX5kVCQ5rGSJAkSZAkGTzPlb2m0StDEARTToAytqMBVsH0
    4XkeWSmJm3buwrYbbtBDfUuBfzFTwBjxsdr7E9OalknH9bLgxWhk5ARq8yJ55OChou1fitYwXgbH3v41OJ4vZZ6Ln+XiI6DK
    TJIk3VyQLbF3zhBrz0pJyLVEN38oSI1mD+Nl4GV8Bj9hZYyQUgom5lLVrG6eWcsojHT2fFrLqCqhJll7pAP49QicsSiXSdT0
    cXmK1YqKJFUl7asBfyWgGBmCZkor0eC7x9C3b59ePCaKCbRt3oKBgX4T8Cm41IykSSVJTh3ibC6n5wPoP1FMIJlWTZqDJqwq
    EcexEMVEVeDP5nLI5nKQFaWM+ay5BJr4oqYYfY0oJpCfnwfP88ik4/q9URQFkY61d4Td17v9X6zR4SFJErq7I5ct7e0cYTup
    VpKCSCkF7eWXXiIuD4uZZKyMMUPBIMREAo8cPKTX9GdUFe0cq+cXZElCSiloszWazlxiYiHiRIvk7MhoKlHpX5AEk5S2li/I
    UjHEmpGlZfkCOVNNkKz7F9QE4nkeCVFEe6TD9Fz6fzWnYnJyEpFIBIqiIBgM6/fRYYAVgp+vIgKzEuAbX2t0MEvlDMTYS/v+
    yGiFGzgFYBSf7L2TUOkvSzLCwSAGBwfx/vEh3Lu3D9Z+Xcpc9P/vj4xCGBsjPT094HgesiTpP63OuV0phl2Mn4ZYl+sIA4CU
    HCdiImHKBbg9NQgFgxgThDJtQWlOiZOEQXPwPIdIK4f3R2JrlhC7bjWAHfhplOJyAG9tZPExXl2yppSCFmjhCa0SNTLBYu/z
    4IGHjf252HXTTXjyu98zSW41p9o2zBsZISGKhOP5imFXygxGBjKSmlNNPoEsSSs+G6MJRSNMHM9DTCTKeik4ntejWlZt6l1B
    WceGZgBr4ssoAbkl2hArgdyabaX1NsW/e02f0eiVaYTFFmxWZti2ows9PT1Qcyrm5/IIB4OIRqN4++13NT7QBgBEkiTMz+WA
    EgMY36M482ehFHt4eBhAscqVMuZ0jtOd5krgN0pdZVYDLgP8RofcaF5VCgfLkqSbal5L++bWzc1rmhF2Xa8hT57nF43N296I
    UgRGTCQgJhKQZcVkCtB/+fl5vRSZPt/OAbaT/CmloBlB+Ll/vd9UK8/xHF547i8hJccJAAhjYxiNTmlbmhtJA+si1vekn8Xz
    PCKRCPr69gEA3hw4ptEGmEavDJeHNTGmtXUTWGh/ZGsvv7WBZqyN783zHFJKQbPTLPRetRp6FFiWNf3uaABUV/zGh+qIFfw0
    7r1YPy6VPtTxo/avnR1MEzg5NWsqf7BzhCtRpKMDvb19ejM7AIwJUbw5cEwDQKTkOJHlOu237r6dVDJppnMcxESxz/b9kVE0
    sC4S6egAMIXR6JTWwLpIfaDFNntMs95GZ5VdgZa0I5q1NjJ3MBSCLM8gIYqmTG9CFPHBiXMaH2jDnp47iLFPIBgKrX0iTM0q
    pgO+Er2ZqyH9G70y+FCdLhGtTGBXFFYsHfbaAt3P8abS4qyaM9Xf+BgvJicmln2ttHjukYMHCcexC3F/xocjf/PXkJLjhA+0
    aWpORUvAr2sCFx8x9RnQXmM7p5h+RkopaO8d/9BG283YNswzjA8JUdQ/b7kRGGqOzSRjZdMpgsEwOK4exaDAqFlYTJ0nv3X3
    ZxEMhkx+wGLh4xUJSBPW668PDUDBT00XCggqlamdLEmynomcSoiYmrikSyBqLtDX3ta1nVRqLqeMIiYS6O8/uizg0/9vb28i
    d919t26nuz01+OjcqC79aWKKArooEj9GsiyKVNkpphEZkxAItGmUwfjSwCx5bqFBnuNYhIJB/OqtfvCBgmbUTliypyCHTLpe
    m0mlbKNvLS3NaGBdZHw8avr7TCqF+oYGfOWrj5YlJlmeR2sjIWOX5DURzO7rJdM7Gp3S6M2eSaVIfUMDgOLNJrXTyKTrtQ9+
    8EO4PV7MKXEyk0pVejtSAg5IbZ1WBEV9yUnNgePqTUC2mjnUH1gs8pNSig0voWAQsdiUbiOLYrwMsNYoTaXxiZWora3d5vu1
    acbQq9tTY5oE8fmDX8Dg4CBSSsH0WUtntf0lz75b27Onh9ARLNScYVkWjxw8hGdf+IlmFE63NRLy6GOPoaenB4lEwmSGsSyL
    pk3tGI2+q8HH4rpmAKqeKKfTIbNBnsDLeLF1czM4lkUoHAbHsQgGw/qcnng8TqxtezzPET/HAwChpgzLckiIIjKypIfqjCrX
    4qARGlKk/oHRTKLdXMbnK7MacmpOt7mNZhg1yyIdPPnUp/eXVWXSKkkAuPDxcNGRbtqqcVy9KVZOzflFmBiHvvR7uHnHNlvT
    z8/xpK+vF0bzi5pgak5FV1cn/p//8mcYGnyXWF9r13VmY6aQru4uMF4GIUtTzlcffRRf/J1/Q+bn8nTeqW4GyvJCaQY9E47n
    cPOObXj77XevTyeYgr4h2IJbOyPoaN+Mti1bCAU4nUbAMD6975X+NN48Ks3sHlu371IKZVqnr1mltukavQu/79q5E09/7xkI
    YwKGhgYRiUTwyMFDxK5/Nh6PQ1HkMr+Edrj19fVWFfWi10avm17n3Xffqc/zWVEYdJHzZ7wMdbuK846WuFctbAAuj58A0FbP
    /l+EAdZjSBG9mNu6bsADn74PPXv2oJqhrksdrnFA1WL9rxSYi82/qXgDK1SQcjxXxqR212z8v3WcIctyiHREABRLtq2MvRoA
    RIUaoErXuNa01L3Y2dSA290EJ68XDaBmFXJb1w343L/er4cB6ZwYo6RfiQReErwG6SPLyoqAT00mlmXLVLwVQJXmddrOyzFQ
    KByGosiIRqNV9RNcMQ2es88lVPpelaZEwKYxSVWzYHke0uhocURLwL+q0l9ngMJcRpf2JVWzplrg//jD38P9n7wfjJfRp4Y1
    tzTr0t4OyFZNsNTB20mZ+bk8ElJiyQFOVpOjNOcSsdhkcQ5OMGTLpHYm0EqIZTl9zk6lz1oL0NoV9dkBeDnj3e0SbjT/UA2T
    0Of6+ABmtAKpJ67LxqQR7+7lcM1qMMT/9e9/j/T29iGRSJjm2cuSXHG+PX0cVQ5aWhno2IoS//TpU2AYH1pamhEKhaqyW5cd
    yjWUANDR6HoJcZWfpa6gcM14ZtYSZqMkXmxqxnLICv5qixRbZ0QguPmypL0V/OtuAv3Jf/oDQge7hkKhZUmramx162zKy8ls
    UvCfODGCSKRDN0OWmsS8FBiXYlLapQbGvExjtTK0xa4rWY+UUX+DMhoFHW3RvLmrG/n5eSiKXHFomFXCVwP4lTQirYb0X9IH
    KMxlNGoGrabNf1dPp63jVcl+pk6Zbvp4sSxn0MpgS1VTljnTiQQEQcBdd99dTBYZsrXUnKI30Wg6WEepGGmpRRm0E8rYQVXN
    VLXl2NaUWU+dPgOf16ubWlT606Z0luXA8ryuiQRBMI2JX6lUr0ZLrVa17qo7wSv1CxgfqzUH6widO2k8WGukh+PYipGUlUY7
    jO9pXCekKIpp9J91Tn8wFEJ//4CeM6CgpA0oO27aVfGGWrXCYuCnAMpAXbbZslyiA3FpA415THqxL1f/HEnCVGwCWTWn1+4s
    B+zLNc3WGvhW86ciA9g5xZcj/RuCLQgGQ5AlCZOTk8hFBVSaKlApyULH8VEpaZSCVCpXkvA/+9nP9LF8xrk5NKFmLHmgti6t
    SYnH40Dp78FgCG5PDSZjk/jOU09ia3tkyZtOGYEChzKC8Xc6vXmtKT83jx+98DxkSUIw3KSXiItiAnt7+9DU0opjb7+NqDCG
    ru5uUz1UOByGJMl6vdDl+B3LoYQoYu5SbMXRHjvQr7sPsDVE0NzaiqGhQXAci67SSBI7Fb3QEyrb/oShMM10c+fnUeN260Vq
    tFlFGBPQ338UDz/8MLa2R0w7tYx2N+0BPh8VFu2HpRMNjGNJqpF+doxQymBDUWQEg+EyJjAuyLscomYZz3N45OAhZFQVxtmd
    VBNPxibxyMFDUNWsbkJSH0yW5KoHCSwm3Y2l48Zzpitg7SpvbwTwsYtcGRPI6hOsxAxyeVj4GC98fKCYuSxFF8pS9IabbYw6
    GJsqaOx9sVAptfcTpbmdE9Oa9tprrxE6c5/3criUmNBr5+nIvjcHjml0sNV0jsP5j47rZQi0MpNOcP7E7g5SDI/Gl12xWONx
    Yyo2gaHBQQQYH+pamhEMhm1BS38uhxEqhR2luaIZRzdaGs2pydgkMqqKzMULyM/Nm0yhyyFFkSGMCRDFBGRJKjbbwFpanjN1
    f+UMwq0wp+DSex/AV7/8voClpP+KNYBdmKkapjgzJuLmHRPYtXNnRXs3HAzi41dfQ/7OO/WJwW//979A3b33YM+eOxYdq0EX
    vlGn+cSJEfA8jxNnT2DqUk4DgE/vf5DQ/VoPPfQQZFnBz4+8ipiSxLe6u8kPf/Sq1t3dTf748GF8+4kniCAIOHs+rfkBRLbW
    AQA5n9DQHulYliQ0LdXDQt9BOBIpboCxaSg3gbpK/2CpqIuqZsvCnf1Hj5qiQUst3Vgu+KH3Ogi2ZeoLUyrksvLrTDoO1HLw
    e/xVhzpX3Qm+nMhQYS6jeRkvqfYQGcaHFjWHo4Pv4p5HHkHq1dcw8Pdv4NHPfqYqwNHnuD01EMYE0HZCKsnPjZ7Xu5UGjh7V
    b0x9oEXvzpIlCf39A/jUp/dDFON4/rnnyMS0ptEb1+iFCTCLTVKudI0syxWz4DYL9FiWK/ML1tL5zOZyVTunlWaGsixX9jyx
    NN1ua3sE77zzTqkpSdL7NVye4vCrjlJfcKngkNS43bqvxvMcBEHAqz9/++ouh65kGrk8fjJ1KYoTIyO4/aaQeYVohZumdd6M
    wK/+BWP/cBSZ536E3v0PFndjVXlDGcaHydgkRDGh25yyPIMtzY36eiM6trw+0ILu7m54GR86O7uKteelKM8777yDn//D30NM
    JNAaCukCoGlTO4LBsG7+2M0Qstv8aGfzWnuN6ez8SEdEN4usjqf1vKwVlMslWodVTRRmqbmg1t/pnNS77roL22+4gfgYr2nH
    QCUcGP1Bq09WjfSvxvxZFgNY37BajcD4WG1iWsPQ0CChX4ZuYTRGeIzj8tjOm3ELgA+f+e/Y/NhX0Hz/fcu+uXQsYEopaBxX
    D1mewWxNUNv7r+4gn3/kIBKJBKFVlSdGRhAKh/Hnz3y/CIg77sQ777yDP33qGU3NqejcsdX0XW/esQ1nz5yq2onDErM07ZZd
    yIqiL+heCtyXG4lZrgZDlcV4xoFgDOPDls1bTAybn5svM+2MM1qN17WU9K8W8KumAezMosUc5EhpF1c2l9OTMJWiLPo04Yc+
    hdauLsTjcdutJZUywcWCtTjtroIsz4Dj6pGMj+PpZ57V+vv7ibUDDKb+4XdQm3+D0K4wl4dFYU6Bjw/g5h3bkM3lbMZ3+PSw
    IV0EUem7LcYAiXhcFwaSVIxKLRZuXQ0ndS1i8NYcjpFJjZGxpUw7RZH1CdJrUZ+2bqUQtJ3QbjCq3TwZ+vPEyMiSQKoEps8e
    uJ9MimnbyMLEtKahJohP9nboTEybWQAgUNeht0oCErq7u4u5jFLUxJpToNdkzWUYJWslM8YOOHS0uiTJZU3klwP09SAagl5K
    qyxm2hl9CVlWwPh5kknHbbvCVir9L5sBqtECmXQct+++hXR2dZXV0Rtviml9j0EKGhlGVpSy2T6LDXItLsCwn995006FiPEp
    08x9KumLCZji7z137EJrS7P+ejqmw2so26Y2rZExq6ndscvo0sIz+nl0RKFSBaCuNPBhGjRQnWlVbJuUK0ad6GORVg7JGFYV
    /GumASgTqFmFuDx+/Pb9eyvOrrQCIaOqaG+PmOzAYCiErJpDxGZKmHEPljE5ZnUwrRoiFA6jq6tTl1Z2h2/X+ELLOOyy0dYG
    D8Bcpr0cW53ni5EgRZKQWKFNfyXAv9zrtJ5/Vs3ptWD0O3AcCy/jhZpT4Vql8OeqMcBiznFGTmr7+u4ld91116LlCsbCNWOC
    y662fqVVlssthabvR6X6UhPOrDuxFgN+tddqjJDQSJOdRLUD+krAbwXjWoOfagvjdzIyrpFBjMO6Llfqr6kGoGZRJh1HINyG
    Q5//jC4dq6nGND3Hi6orSKstr662p9dW+peYwM52NQLeyAwrAb+xBMLPMLqjWAnUay3trWUnRjNnOREmq2aifz8xMqJn49sj
    Hfr2HkWR15wh19QJ/p3P3Ueo6eP21Cy7JHm9ifEyULF4V5d164m11kcUE2U1TdZwL6rJ5jLlZQ3VSv/VADmVvHbgtz5/KZBa
    mcD4XX7wzPcxcPSXpud/5pEv4X//va+siwm36gzg8vhJYS6jbW9vInQJ3WKVmrjK+luraWm0ztOnwBeEsUXNCFGM68kzoy+x
    nMUb6+XcLgb+lbR42l3/d558EiPDH5Q99urLP0agjsHnD36hbCcx42O1zFzm6tcAPM8jGhX0G26UfrT5/WpmjGoc1rgolvYF
    j+mO22LhP2NmV5EkU0Gg0eyxfrbdtayl2WMHfBpUoNlq+n/j8ysxvtV3YVkOP3rheYwMf4D6hgbb+UZvDhzTevftM4WoDVlg
    7ZowgXJqVj8kRZHLuNkacTEySDV1/ust/a1dWfF4HKdGhuHneFNIlEp3u6pXyVCwR4G9WLOMfVP66gOfgjqr2v/d7ndjCfpy
    tMGJkRH86q1+dHXfimAoBJ7nIYyNmbTBhY+HydDgIPb29q2ptnOvVdeNy8PaJqcqbRu3YxC7ppi1YBJraXU1jivtrfUyPl3q
    szyPqdgE3nnnHZw5fQrC2Jg+OTrS0YE9e3pw5z33wM8wOiOoahYMinUx1jLmtW42sZIRzIttoK/Uh7GY+WcE8csvHQEfaNN6
    enoIUGx66enpQTAUMvkDbw2OYW9v36rG/ddNAyy24pL2oQLmun/jFAK7ZXVGJrHLsFqLq6rtGjP2/FYD/ng8jsnJSb3Vkl7L
    kb/5a/z0py9bVTq5AGBk+AO8/uor2LKtW/vWN36f7Om5w5YJrhT4F5P6q8UEVPqnlIJ2++5byJhQHOtOCxUjHR3o6r5V1wSX
    oie1yclJwnGsKZN/TTAAx/OLqkfq4Blvup9hAMZc6lBpHIexNoiGJfNz85Dm5LLPMGYbZVkx9fyyLIdIJIJQKFTWX2xN0NE+
    2YQo6sAPh8MYGnwXTz/zrEbneS5GFz4eJn/077+Fb/zBt/DIwUNlTLCeZLT1jfsRlmvmWsfJL8YE/f1HEWjZRmaSMXxw4pz2
    2Yd+m3A8j1+89aH2m6ET6NyxlVC/gO4Ma25utt1vsCoMkFMzhbV4Y3qYdgeREEUcD7iwDRympiTcOKdhJlAHpAG/j8cNHg8W
    Sw5VUxhnzd5a4/qJeBwjw8NQZjWwtQQPHngYXd1d+pRkI/itjES/UzgcRv/Ro3j6vz4FAGTLtm7NOH9fm01XnEL9zPeeBgCd
    CXAFShuM94ZKcaP0r1TKbddHUHy9iKZQUM/cWz8jIYoQEwkEQ8D7x4fw9PeeIUWT6CX81bPfJd9+4nG8PzKq8YE2zKRSZCaV
    QjaXK7aqJrQ18FEzBfd62JN29FFmDPB34NwHgzgOICpdyLbzW3yhrc34FYB6zYO6QAtunCt+8bnNxaFINwA4HxWW3L1baRMK
    w/gQDIbR3h5BZ1cXJicnceb0Kbw10G+alGC/7E02RXQo+PlAm76PYKE0o8m0MNtOOzzzvadxc1c3du3cue7jQoy7zyjQrSCv
    1ChDiwBNFa9eL2RFwURsUq+Tyqo5U2HcqdNnAACj0Sntd7/yKHnooYfwk5/8LSRJgiAI+OPDj+Pzh37X9FkZWYIsK0jGPtbW
    IhiybtWg1rBdenoaHwE4nz5fPL/pOV8UF7KuHOdLTUwhMz6BlvbtuBBXEQ8z2C5Noi7QgunNzeBWKbzJ8jy6wmE0NzfjxMgI
    rPt2jYAwvi4YDCMaFfDsCz/R+ECbDnzjUgh951UjIWhsQgN7K8bHo2Uhvz///vfwp9/5bhVzNOXLAvpS0nwxoC9V0m0aGa8o
    SMTjFm3ihaLImJq4pJef7+npgSBEceb0KYxGp7TzUYGcjwrY3t5ERqNTGjWD/BwPQRDWLIm6Zgzg83qRkSVTZaCRBgtRBKcT
    qCeuLADMNnp8RCv4hHMn0XhrBzA+gXQhgyiTzDYWAr7j0bPYRuYg8wQFLYPfAi5r4puxlCEcDqO5tdV0jdTmNxblUUZW1Sy+
    /8OfaFJynLS1tSPS0QG6CHtiWtNq8yKx2xtGl1UYmWBk+AMce/tt9O3bp0+IqNR2uByQLwX0xTLSS+0AoN1cpmsszVYSEwlM
    xCbBG5ZsU2tgTBAgJcfJvXv78J0nn9RDoFJynIwMD+P5555F7777yxzsc6Pnr90lecKYgObWVlN9fMzvBRQgNS1C7KJILC6s
    rJlRIUyfAW4F2seTWQCYVoo/xdBWn5gZwzYwq6IBjBEjq69i7Uwyao0jf/PXmBTe08EPAKdHJ7RMOg41p2JOiYMPtIGuAuID
    bdr29iYiJhLgA23aTCpFrI5h3759y5L81Jm3gtwI7Ep9E1ZwG0u6F2tTXKx4kI5ZCQbDejOPkSYnJjAandIAkFAwiNdffQUH
    PvNZSJJETUhy4DOfRV9fH55+5lmTH3J6dEJbq1zQmjFAc2urLoUysoTJiQm8/NIRPfrCsBdR8LlRAyDfuakIunoG+fqFL/px
    /UJYJOhi8cH0OQDANnSvmYlGp8VVes5UbAJvDhzT+EAbgqGQ3lmWUQqg7ZMdkb1IplUSqLsTY4KA948PkVFA1wjW7Of7x4cg
    CGMVi8aswKfb1GmD0XKGiy0m/Zczf9TqJxkjbXQHG/2/j/FCFBP6+qf2SAcOP/EnwMJIGjImCHj8iW9jaPBdXWh42DB+8daH
    xckQ15oGoP2fkxMTpRGD/Xrqe3w8apbh/3gBHjascfkkuXhvK1zZeRR8bmyp25aNtqk+ABDrDUvVyJyprKDa7qKlTKOlyopZ
    nscbr78GKTlObtu9Rx/0RO3ar//br5JIRwTPP/ccxEQCW/ftw+NPfBsvv3QEL/7oeSLLdRrH1ZdpgZlUCsKYgD09d+j5Bbtr
    Max+MgHemIW2m6K30nmi9G/G8ZGLaZ+yXILXCz9X3A5P5wyVlvORPT134DtPPYmRY7/C7e46/FKexssvHdFLzf11YSAdX1Pw
    r3EtEKcPeRUTCfzzb97TQptvLFZcFs0EkxmQuHiOzDU0YO7IiC4hkw0XfDyARqZYXkyZY8STw5BUU5zVHwrpq5SMN4TaqBQE
    NMlmTJpZr5cm2azJOF1DSJIu/QGQkkpHA+siX/vmH6Bnzx787PXXqarH8PAw2dvbh729ffAyPvzPH/43oua8GuNlyrRAVBjD
    nffcg5yatS35pjkKnud00FcyW5Y7SZoOB5CkhUSjFeRLjU6xOswcy4LnOX2NrDA2VjaL6P2RUc1d2rHGB9q0V17/JT574H6i
    zwMCrr1qUDWnYlP7zYRKIhqu5Lj6kgoMa/NzOX1dJ6mt07TZNAltvlGbU+Kl7Y5FM4HStJovrtL8x+LPiYYYnvjpz1Hf0ABS
    W5Sqt+++hfz2/XuXtUzCDkCVzB+G8WFo8F1IyXHSHLldM45b+f2v/lvs2rlTl5iBlm1EzUgaXc5NWylv270H7x8fIoy3TbPL
    jVRqEM+qubLkHU0QVgt26yBgK8izuRx8Xq8t0O3Gt9iBnzIntd2NLa3G1aiSJOPll46ggXWRWC6gHastnr2UHCf9R49iPcm9
    ktHhqGIWaDAYQnt7O2RZQUtLE7775H8mP3rheQhjYySlMPpKU202Tej2QwDwsGGtWJpQXORMH29o2qpps+kyBtFm00RKpvHq
    y8MY+OXP8K1/90fo7OrSd4VVSuwYs55hPgyWZU3zOa2JsxqPG0NDgzCuOqURDerAsqVBs8nYxxpdVK0oMoYGB/Hij57Hbbv3
    mPb0Gs2gs+fTmqpmiV05AV2Ct7U9gnA4vGgHm9Uer8ZcoSNdshXKIKx92NbiPuP/BUGAXMqW01DwaHRKW1hdW3T6x8ej4ANt
    2le/dJDk1Cxeef2XGh9o02ZrggDi67bayb3S+fmLNZW8PzKq/dWP/4rsf+ABnQn6+nrR19eLWGwKgiCQs2dOQRAEDA8PQ0wk
    dAlB14DS5JKUTINqCQoe68JnWZ5BfQMIH2jTnjj8f5Nv/MG3sP/Aw5iKTYBlgzoYrNqBFrAZbyw1lezMH5qlrM2LJANofKBN
    27Onh/zh//lnaPTK+Po3vqmvWU0pxSXTYiKBV17/pTaTSpHR6JTmrwtDSo6XnVttXiR2ZQoU/DTBJhmG1Fq3RC4V36fS3Qhy
    Cm59GpvXW3FyBx0FExXGoMxqyEpJSJKE6RynjzSkkTDGyxh3Huvgl+UZiAkX2tra8ehjj5Gt7RGcjwr44sEDZPDdY5iY1rS1
    bpwyFj+6L3cRcyX6yxf+l3b6zMdk9y27EColm8LhMJpbmstWcApCFLHYJChTCIKA8wmNJGMfa3ygzVhjQ4ylBhT8RobYsq1b
    e/FHzxOgWGYQj8fLKk9Roe82GAwBYsJUT0S1wdkzp0Dj/lT637Z7D6LCGD789f8HAOjr24eEKOpziKhWa2Bd5AKAT/beScYE
    AZMCYBcNotdnJ4XFREJ3gpcDcuOYQd1UCdmPWJGVoraoBHDKpOWzlKYse4gDpDCX0ajgMj5W/L1R15rffvwwRoY/wOEn/gTd
    3d0Qjx4ljJfR1mOhX+U1qavAgYyXwXvHP9QKcwqhM23o/EfqIFGV3t7ejkik3cQUsqwgGo2SeDyO81EBE7FJiPEpJESROlQk
    pRT0A77w8XnUNzToUueZ7z2NYDCEO++5R29PtCaYqENsXEQniomyuZw1HrfttOSOSASDg4O6L8LzHDmf0PQRjFKyWDb9yMFD
    CIZC6OruXnKNqyTJtku57coUrI0pPq8XvpIEt8vS0vegZkoyraIwp1QB8qnSgF5o1sEHduXJi5Usk9o6LaUUIEuS/h5d3bfq
    1xVLZtYk5l9pg6h7sResxoW8PzKq+evSYPw8afQWpwP7+ADYWoKR4WFT9WgkEkEwFEIk0gGWZdHe3o7OzpsB9JbHwhMJxEWR
    TMUm9Ni4rCj64NtguAmdXV3oiLTbLthbbPG2n2F0LUCZhjKAERjtpZ1ZKaWgffbA/SQYCiEZ+1i7rWs7oebSK6//Ev/58f9A
    Hu14zDQpGYuMd1nKZgeAJoMUtwM6HUeeTKuYKQ3UoVlqox9jBLnL4ydqKUDt8qAiyKutyS8GPtKwaoAGtpFO7SN9+/YhGAwh
    KoxBGBvDeoJ/6S2Rq2QSJePjAKBdMmgHf10YrY2E0PqZMUHAW4NjUDOSRv8eCgYRDDehtaVZD3fSTY2RSFFrVENLTVWj7Yxq
    TjVVfhqzwsYwHjW/eJ4jvfv2oT3SQfr27cN3nnqy6Me8fxLuWZHM+zdpak7Ff3r8T7X/8EffIIuVHzRtakdWzZnsb2NUxVq0
    NhGbLM4QNTicRiluN/IRAFTDmHEjyLFGTSd2ZlBKKWjb25vImwPHtO3tTYR2hFW65rUCf9Vh0MvVBnavzaTjGE1DM9qPDWyC
    oCaI6RyH6ZyG84kEcCYBNfOORgvLqAZpDtbp4xaNuQCjOVNtSJQu5Pvo3Khp4QXNyIpiHOPjUXjYsFZs8veabPM777kHr7/+
    On71Vj/4QBvOzIq43V2HY3qzzQz+9KlntN//6hcr9gvcvGMbfIzXZP9ToFPTj4K8IAlYzBZXPX64PCibo7mc9aFYtRmhRS0w
    k0qZQttiIoEG1kWob7NeNv+K8wDrMdKkGAmK6lGeBtZFXHykWFFpqLKUJAlZicekmEZzsE6XhqbsaMnPoE0axpi/Xbm0KMb1
    8KPVWRbGBMykUthSTIBhfi4HeBl9zeixt9/GT156nSbIkCqw2tnGOgKlYADBOHn5pSN67ZCxKG7Ltm4tm8uRgaNHTc6nsbDO
    CnKXx08qSXDTcgkzabgCxAfaNFJbp4e01ZyKFBhTseBqS/9qwL/8LZFrzAQeNqzRyMmFj4fJBQDAB7rkMDIFIMHlYSFLxapD
    qg2M0nMqISJTcvion1FWM2NI4vg53rabiQ5tQoViv2df+IlG0/eZdBwcV192Q/lAm5ZSChDGxgjVJLSBxl8Xxl//r1f08J/x
    nDMVQLtWEnutqLigpN50zdThXU1cVQv8FWeCl/sBy/EhGC+D+bk6U8LLKClnUimdKWhyjG5+8deF9fr7+kALAnUMguEmBIMh
    fcBsNTN4KBMYcwBjgmBS326PtxjPFhPoP3oUNB9BJS7tD6D9rm6PF4yXAZV4c0rclA1OxsfBeBn9nK6FGUpYpUFki33flWAN
    V2NDzHI4vLjMAibHyQg+o7YwvmfJ0UYyDg1YqB+ni+2o/0DX8siSBI7n9VZAqgny8/Om4jJFkfUyXuNN0WbTZHh4GCmloJHa
    Oh34kY4O9PX10fHmZGR4GIODg0gpBY0yBTWVjDd4PW725QoorPOQMlyLtUCrEVGiTGAshaARBSqBqeqsdBPpY7FkRgMyJcYo
    v+kNrEvf/GikHVvrSCgYLDqfJQmvj08svTd15IB6bXt7E+mIRNC7bx+GBgfx9DPPap/svZM8eOBh9O7bBzGRIK+99prpva4X
    sK0mA623IHBficNe6sDUnLoQafGENbs1qGWzfJZ5cPT5F+ScBkyXPT51aYEBrYClxXwppYDburYTSZJIX98+dHZ14cTICG14
    J4OsCw8eeBgsy0EYE0zSn5pG1wMttbK2Wia5ElrQfSUPrJLUXosDmp+zL+d1e7wVH7Nz3GDKH8xAGBvDHz/+hO3jPT09+rK9
    l186opdI0O9R6XOvBrpc5lxMQC33vq8l1bRv23nvdGr6vivx4fP5ebhLafyVHsL8XA6FQn7Jf5VoscdmZ3MoaNCvkVJtqXy3
    tpZBfPI8ef/4cfTccQd27NiB2tpanDp1Cg8+dAAPHngYH37wPl756U9xbuziwtJtVcHVTtWcqavGveL7Tu/9lQR/Y2PjP11R
    BjAexkpBvi5AsGEC6j/U1zfgwuS09i+/HoQ4dZF4vV5sv+FG5PN5DAz0o//oUYxdSGh+P6drjeuFLpdBlrrv68EA7qv1cK8m
    84AmvqxEJz80bboBtXmRvDlwTHtz4JitPdzAusiFyWkNG4iM9/Bq9XdcV+OhXY22cSXJnVIKWm1eJLM1Qc1fF0YD6yLGDCf9
    /0YD/7VyX92OxF8eE9AQLJZoaKHAjyUz2rXw3db7Pl8tGsHt3JLl30DZotpjOZiScsVdAw7orwVyGGCVJJrsAP6aJJdzBA45
    DHAdJF4cuobMjqvoXruvxoNx7GcH+BvaBzAelMMMDug3tBPsMIMDfCcK5DCDA3iHAao/cIc5HKBv6DzAcm/SRmUYJ/LmJMJW
    HQhrzUwOaB0GcKSqQ6tC2Yzc4PIy/tPOUTiEjZwJ3ihjOBxyCHpXn+e4zgAFLX/cORKHNpz0r3HNuGbz8xdqPZ4J5zgc2lAa
    oIR5VyqVnvNz9bPOkTi0kcjP1c9OT6fOuZLiJbUG+Y+cI3FoIxHFvCsuxmd8fi7lHIlDG40S4vQ5Vy45cWle085Sr9ghhzZC
    BMhV45qZjp077gIAJZMbbWgMRZ2jcWgjUENjKDo9nUrrYVBBuPgx5/cNOkfj0Eax/1Mz6VGdAdKx4RnHDHJoIyXA0pmZ9wHA
    tfnAwTrHDHJooxDr952cSafHc8mJSzh82FUjnT2ZA4DsvC/bHOLaJEm+zzkmh65Xaqyv/8XFS7E3VDkZw8CApk+FSMeGZ/Ka
    5yTH+t9wjsmh65E41v9GLpebmI6dO247FuXj0bMCz3EnnaNy6HoknuNOTs/MlDYeHqopOsQGUuVkrLV9Fwdtnp+dm7vROTKH
    rifp762tjZ/+8O3vF/9yUrNogMMuAJicGj/taAGHrkfpH5ua+rVR+ls0wIAGHHalk38bd7SAQ9eV49tQ9+NMNqOOnXnv/zVK
    f5vRiE8UqC/Q1NTya+foHLrWyUXIWcbLTEyn0m/CNilmQ6qcjHn9da2hYECQFeUTzjE6dK1SS3PTczPp9Pj46Ac/Lpo+J7Ul
    GQAAkvGLJ7ZEbrhTKxRUxxRy6Fp1fKEV5ItT8n/NyVM5K/gXZQAAyMy65E2bWnyKrGzRgKBzpA5dS6ZPoLHxny9OxN6cvnRy
    xE76L8kAqpyMEQ8bbGlqyjimkEPXmukzMRG7FDt/8kXgTg/wj/Mr2A9wqObC6IevzKTT463NTU85x+oQroGNPa3NTU+lpbT7
    ojDydDG8f2yu0vPJ0m+pEYBo3bff++80aLfH4/EvOcfs0NVKTeHwD3Kzs3PRS+NP5ZITl1ZhQwzRAOCs8NFPCMh74XD4x84x
    O3S1gh8A4onpF6sB/5I+gJHyWVmayc2dDzUEg37Wn8hkMrc4R+7Q1Qb+C5cm/9JY7LZqDOAwgUNXK7VtaXsqn5/3LIDfPuJz
    2QxgZALOx9U3hZtOZLK5TxQKeecuOIQrMYh486ZNT6WltDs2mXihCP7KEZ9VYQDKBMn4xWNsfWhnKBg4oaqzoXx+3skTOLRu
    5Ge5402h0I/TUtodvTT+lByPnis+crGAZfUHXwYl4xePubwcu6m1ZYIQl6qqqpMxdmjNqaGh8Y2G+vpjExOxS8LZ40/ks7KE
    FTfIXyalpydPZ2ZdcmNDvRYIBIYdbeAQ1qyhnTm7qbX1uVxOnY5Nxf+pmOTCZU6IuGw67FLlv5uYmjj/G7Y+tDMcDp2pra2d
    cBxkh1aTwuHwjxvq64fiCVGdzc+9EBNOvF1Mcg1ol/O+ZLUvtLHlxt1bNrX0eb3eVkmWb06lph90bp9Dl2Pu8Bx3Mi2l3dOp
    9JvxC6ffWGhqOXLZ0ReyZhy7ZeeDHZGtuwv5Qr0kyzfLSuZBZ3ujQ6gyusOx/jd4jjuZy6m+ZDI1WixrWH0ia/1lwlt2PtjS
    FL7J6/W2qjm1Vclkb84o8m7nNjsEm8gO5/f92utlsjPp9HhqJj26IPHXhsh6fbnGlht3h4KNNzY2NtxYyBfqKTPMzs7tdjTD
    xpX0tbWe46zfd5LxMhO5nOpTc7Nn1wP4684ARtpy4y27fLVMd2Njw40AQBlibm6+cXZurnV+bp4taNoOwFl6fb1szXQRctbt
    cSu1Hs+Ex+OeZrzMBF1TND2dSq8n6K8YA2w+cLDu4usvpa2ageV9qq+W6Wa83s0+v89PHyvkC/WuGteMA6Nrl+g9pD+zmWxG
    zeUuZlV1VlGy0fK6ncMu2pu+HvT/A/3ex24sP8oQAAAAAElFTkSuQmCC
    """

    static let image: UIImage? = {
        guard let d = Data(base64Encoded: b64, options: .ignoreUnknownCharacters) else {
            return nil
        }
        return UIImage(data: d)
    }()

    /// 圆角徽章。解码失败时画一个空位，不给用户一个「消失的图标」。
    @ViewBuilder
    static func view(_ size: CGFloat, radius: CGFloat? = nil) -> some View {
        if let img = image {
            Image(uiImage: img)
                .resizable()
                .frame(width: size, height: size)
                .clipShape(RoundedRectangle(cornerRadius: radius ?? size * 0.24,
                                            style: .continuous))
        } else {
            RoundedRectangle(cornerRadius: radius ?? size * 0.24, style: .continuous)
                .fill(Color.white.opacity(0.08))
                .frame(width: size, height: size)
        }
    }
}


// ==========================================================================
//  SXKC/UI/MainView.swift  ——  主界面
// ==========================================================================

/// 主页（1.60 极简重排）。
///
/// 思路：不再用一张张卡片把内容框起来。状态直接写在底色上，靠字号与留白建立层级；
/// 全页只有一个强调色（蓝），用来标记「开锁」和可点的文字入口；
/// 次要操作（启动 / 熄火 / 网络开锁 / 网络锁车）压成一行灰色图标；
/// 分隔只用 1px 细线，不加投影。
struct MainView: View {
    @EnvironmentObject var e: AutoEngine
    /// 1.87：B 账号车况（充电时自动弹「充电详情」）
    @ObservedObject private var llb = LLBStore.shared

    @State private var showSettings = false
    @State private var showEngine = false
    @State private var engineStart = true
    /// 1.35：全屏地图页
    @State private var showMapPage = false
    /// 1.84：车辆信息与预约充电弹层（菱菱邦 / 52Car 渠道）
    @State private var showLLB = false
    /// 2.33：能耗统计弹层
    @State private var showEnergy = false
    /// 1.65：主界面下拉刷新
    @State private var pullBase: CGFloat? = nil
    @State private var pullY: CGFloat = 0
    @State private var pullArmed = false
    @State private var pullFired = false
    @State private var pullDone = false
    @State private var pullDoneSeq = 0

    /// 版本号从 Bundle 读，装完一眼能确认是哪一版。
    static var versionText: String {
        let info = Bundle.main.infoDictionary
        let v = (info?["CFBundleShortVersionString"] as? String) ?? "?"
        let b = (info?["CFBundleVersion"] as? String) ?? "?"
        return "五菱控车  v\(v) (\(b)) · \(AutoEngine.buildTag)"
    }

    // MARK: 1.93 云端兜底（B 账号：门锁 / 车门 / 上电）

    /// B 账号 `doorLockStatus`（实测随落锁/解锁实时变化）
    private var cloudLock: Bool? { return llb.status?.lockedState }

    /// 1.71：启动 / 行驶中车机清掉设防位不代表没锁（行车自动落锁）→ 已锁车
    /// 1.72：行驶中被手动解锁过（driveUnlocked）→ 如实显示未锁车
    /// 1.93：A 一直拿不到状态（armedKnown=false）时，用 B 云端锁态兜底，并标「云端锁态」
    /// 2.24：状态大字四态 —— 行驶中（直接显示时速，不显示「行驶中」三个字）/
    ///   已启动（显示 "Ready"）/ 未锁车 / 已锁车。
    ///   优先级：行驶中 > 已启动（READY 上电、含 ACC 通电、静止）> 锁态。
    ///   车一旦启动/行驶，大字只显示时速或 Ready，锁态退到次要位置（heroNote 下方不再挤）。
    private var armedText: String {
        if e.driveRunning { return "Ready" }
        if !e.armedKnown {
            if let cl = cloudLock { return cl ? "已锁车" : "未锁车" }
            return "状态未知"
        }
        return e.armed ? "已锁车" : "未锁车"
    }

    /// 2.24：状态大字。行驶中时这里直接显示时速（数字 + km/h），不再显示「行驶中」文字；
    ///   时速数字单独放大一档（36pt），比状态字更醒目；其余状态显示 armedText 文字。
    @ViewBuilder
    private var armedLabel: some View {
        if e.drivingNow {
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(String(liveSpeed))
                    .font(.system(size: 36, weight: .bold))
                    .tracking(-0.6)
                    .foregroundColor(UI.accent)
                Text("km/h")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundColor(UI.dim)
            }
            .lineLimit(1)
            .minimumScaleFactor(0.7)
            .accessibilityLabel("车速 \(liveSpeed) km/h")
        } else {
            Text(armedText)
                .font(.system(size: 30, weight: .bold))
                .tracking(-0.6)
                .foregroundColor(UI.text)
        }
    }

    /// 2.25：时速是云端快照（非逐秒实时），在 heroNote 下方给一行小字说明，
    /// 避免用户把几分钟前的快照当实时速度。
    @ViewBuilder
    private var speedSnapshotNote: some View {
        if e.drivingNow {
            Text("时速为车机上报快照，非实时")
                .font(.system(size: 10.5))
                .foregroundColor(UI.dim.opacity(0.7))
        }
    }

    private var armedColor: Color {
        if e.drivingNow { return UI.accent }
        if e.driveRunning { return UI.ok }
        if !e.armedKnown {
            if let cl = cloudLock { return cl ? UI.ok : UI.warn }
            return UI.dim
        }
        return e.armed ? UI.ok : UI.warn
    }

    /// 手里有没有可用的车辆坐标
    private var hasCoord: Bool {
        return carCoord != nil
    }

    private var carCoord: (lat: Double, lng: Double)? {
        guard let c = e.car, let lat = Double(c.lat), let lng = Double(c.lng),
              lat != 0, lng != 0 else { return nil }
        return (lat, lng)
    }

    private func toggleMap() {
        guard hasCoord else {
            e.log("⚠ 还没有车辆坐标，先点一次刷新")
            return
        }
        showMapPage = true
        e.log("▶ 打开地图页")
    }

    /// 2.32：第一格「蓝牙」—— 标题固定「蓝牙」，连接状态用圆点颜色表示。
    private var bleCellText: String {
        return "蓝牙"
    }

    /// 2.32：第一格 = 信号强度（如 `-58dBm`），连不上显示 `--`。
    ///   圆点（绿=已连接 / 灰=未连接）在 bleCell 里画。
    private var bleSignalLabel: String {
        let rssi = e.rssi > -120 ? "\(e.rssi)dBm" : "--"
        return rssi
    }

    /// 2.32：第二格「充电」—— 单行「充电 ● 状态」。
    ///   未插枪「充电状态」占位 → 现在返回「未插枪」；已插枪「已插枪」；
    ///   充电中返回「快充 · 时间」/「慢充 · 时间」。
    /// 2.32：充电格主词 —— 充电中「快充/慢充」，否则固定「充电」。
    private var chargeHeadText: String {
        guard let st = llb.status, st.isCharging else { return "充电" }
        let kind = chargeKindText
        return kind.isEmpty ? "充电" : kind
    }

    /// 2.32：充电格后缀 —— 未插枪/已插枪/剩XX分钟/已充满。
    private var chargeStateText: String {
        guard let st = llb.status else { return "未插枪" }
        if st.isCharging {
            let remain = chargeRemainText
            return remain.isEmpty ? "充电中" : remain
        }
        switch st.plugState {
        case .some(1): return "已插枪"
        case .some(0): return "未插枪"
        default: return "未插枪"
        }
    }

    /// 2.29：充电类型。接口没给专门字段，按功率粗分：
    ///   >450V 或 |电流|≥30A 算快充，否则慢充（同车辆信息页口径）。
    private var chargeKindText: String {
        guard let st = llb.status, st.isCharging else { return "" }
        let v = Double(st.voltage.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let a = Double(st.current.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        if v > 450 || abs(a) >= 30 { return "快充" }
        return "慢充"
    }

    /// 2.32：充电剩余时间（分钟，车机上报），满电返回「已充满」。
    ///   格式「剩35分钟」/「剩1小时20分」。
    private var chargeRemainText: String {
        guard let st = llb.status, st.isCharging else { return "" }
        let soc = Double(st.soc.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        if soc >= 100 { return "已充满" }
        let t = st.leftChargeTime.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let m = Int(t), m > 0 else { return "" }
        if m >= 60 {
            let h = m / 60, r = m % 60
            return r == 0 ? "剩\(h)小时" : "剩\(h)小时\(r)分"
        }
        return "剩\(m)分钟"
    }

    /// 2.32：充电状态指示点 —— 五种状态各一色：
    ///   未插枪灰、已插枪黄、慢充蓝、快充橙、满电绿。
    private var chargeStateDot: Color? {
        guard let st = llb.status else { return nil }
        if st.isCharging {
            // 满电绿；否则按快/慢充分色。
            let soc = Double(st.soc.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            if soc >= 100 { return UI.ok }
            return chargeKindText == "快充" ? UI.orange : UI.accent
        }
        if st.plugState == 1 { return UI.warn }
        return UI.dim.opacity(0.55)
    }

    // MARK: 2.32 车机状态点 —— 做成小地图右上角圆点（只留点，不带文字）

    /// 车机状态点颜色：在线绿 / 到期黄 / 离线灰；没拿到车况不显示点。
    private var gsmCellDot: Color? {
        return gsmTag?.color
    }

    /// 2.32：车机最后上报时间（A 账号 `sdt`，秒）。没拿到返回空。
    private var gsmTimeText: String {
        guard let c = e.car, c.sdt > 0 else { return "" }
        return CarAPI.fmt("HH:mm", Date(timeIntervalSince1970: TimeInterval(c.sdt)))
    }

    /// 2.32：车辆信息采集时间（B 账号 `collectTime`，取 HH:mm）。
    private var llbTimeText: String {
        guard let st = llb.status, !st.collectTime.isEmpty else { return "" }
        let parts = st.collectTime.split(separator: " ")
        if parts.count >= 2 {
            let t = String(parts[1])
            return t.count >= 5 ? String(t.prefix(5)) : t
        }
        return st.collectTime
    }

    // MARK: 1.64 车况读数（电压 / 温度 / 车速）与方向 / 车机信号

    /// 1.75：用引擎算好的可信车速（熄火 / 旧缓存归 0），不再直接读 car.speedKph
    /// 1.93：A 没有车速时退回 B 的 GPS 估算车速（`llb.estSpeedKph`）
    private var liveSpeed: Int {
        if e.liveSpeedKph > 0 { return e.liveSpeedKph }
        return llb.estSpeedKph
    }

    /// 2.18：未启动时主页读数改用 B 账号（菱菱邦）的剩余电量 + 续航里程，
    /// 替换掉原来 A 账号的小电瓶电压 / 温度（电车真正关心的是电量和续航）。
    /// 电量 `batterySoc` 已是百分比数字（如 68），续航 `leftMileage` 是公里数。
    private var socText: String {
        let s = llb.status?.soc.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if s.isEmpty { return "" }
        guard let v = Double(s) else { return s }
        return v == v.rounded() ? String(format: "%.0f", v) : String(format: "%.1f", v)
    }

    private var rangeText: String {
        let s = llb.status?.range.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if s.isEmpty { return "" }
        guard let v = Double(s) else { return s }
        return v == v.rounded() ? String(format: "%.0f", v) : String(format: "%.1f", v)
    }

    /// A 账号是否处于「上电 / 启动 / 行驶」状态（未启动才显示电量续航）。
    private var isPowered: Bool {
        switch e.vehStateText {
        case "已启动", "行驶中", "ACC 通电": return true
        default: return false
        }
    }

    /// 2.19：启动/行驶（原地）时主页读数改用 B 账号的电机温度 + 电池温度。
    /// 接口字段 `tmActTemp`（电机）/ `batAvgTemp`（电池），单位 ℃。
    private var motorTempText: String {
        let s = llb.status?.motorTemp.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if s.isEmpty { return "" }
        guard let v = Double(s) else { return s }
        return v == v.rounded() ? String(format: "%.0f", v) : String(format: "%.1f", v)
    }

    private var batteryTempText: String {
        let s = llb.status?.batteryTemp.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if s.isEmpty { return "" }
        guard let v = Double(s) else { return s }
        return v == v.rounded() ? String(format: "%.0f", v) : String(format: "%.1f", v)
    }

    /// 1.70：车机网络状态。原版 `lloc.gsmol` **不是信号强度**，只有三种取值：
    /// 1 = 在线，2 = 在线但服务到期，0 = 离线（其余值当没给）。
    /// 原版界面也只画 `st_gsm.png / st_gsm_off.png` 两态图标，没有 1~4 格；
    /// 之前把它当格数，平台恒给 1 就永远亮一格，所以改成「圆点 + 文字」。
    private var gsmTag: (text: String, color: Color)? {
        guard let c = e.car else { return nil }
        switch c.gsmol {
        case 1: return ("车机在线", UI.ok)
        case 2: return ("车机到期", UI.warn)
        case 0: return ("车机离线", UI.dim.opacity(0.55))
        default: return nil
        }
    }

    /// 2.08：三类提醒（开锁锁车结果 / 自动模式警告 / 刷新与启动熄火结果）
    /// 合并成「已锁车」大字正下方一行。优先级：⚠ 警告 > 操作结果 > 刷新结论。
    private var heroNote: (text: String, color: Color)? {
        if e.whyText.hasPrefix("⚠") {
            return (e.whyText, UI.warn)
        }
        if !e.lastResult.isEmpty {
            let c: Color = e.lastResult.hasPrefix("✓") ? UI.ok
                : (e.lastResult.hasPrefix("✗") ? UI.warn : UI.dim)
            return (e.lastResult, c)
        }
        if !e.refreshNote.isEmpty {
            let c: Color = e.refreshNote.hasPrefix("✓") ? UI.ok
                : (e.refreshNote.hasPrefix("✗") ? UI.warn : UI.dim)
            return (e.refreshNote, c)
        }
        return nil
    }

    /// 状态大字右侧的读数（1.64）：行驶时显示车速；停车时显示电压 / 温度。
    /// 2.18：未启动时改成显示 B 账号「剩余电量 + 续航里程」（替换原电压/温度）。
    /// 2.19：已启动/上电时，显示 B 账号「电机温度 + 电池温度」。
    /// 2.20：删掉原来的电压 / 温度 / 车速三项读数，只保留两档：
    ///   未启动（熄火）→ 剩余电量 + 续航里程；启动/上电 → 电池温度 + 电机温度。
    /// 2.24：配合状态大字四态 —— 行驶中 → 时速（已上移到大字，这里显示温度）；
    ///   已启动（静止）→ 电池/电机温度；熄火 → 电量 + 续航。
    ///   云端还没数据时什么都不占位，保持原来的留白。
    @ViewBuilder
    private var heroReadout: some View {
        if isPowered && (!motorTempText.isEmpty || !batteryTempText.isEmpty) {
            HStack(alignment: .top, spacing: 14) {
                if !batteryTempText.isEmpty { heroStat(batteryTempText, "℃", "电池温度") }
                if !motorTempText.isEmpty { heroStat(motorTempText, "℃", "电机温度") }
            }
        } else if isPowered {
            // 2.25：已启动/行驶中，但没拿到温度数据（多为 B 账号菱菱邦未登录）→ 给兜底提示，
            // 不再整块留白让人误以为坏了。
            VStack(alignment: .trailing, spacing: 4) {
                Text(llb.configured ? "暂无温度数据" : "未登录菱菱邦")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(UI.dim)
                Text("登录后可看电池/电机温度")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim.opacity(0.7))
            }
        } else if !isPowered && (!socText.isEmpty || !rangeText.isEmpty) {
            HStack(alignment: .top, spacing: 14) {
                if !socText.isEmpty { heroStat(socText, "%", "剩余电量") }
                if !rangeText.isEmpty { heroStat(rangeText, "km", "续航里程") }
            }
        } else if !isPowered {
            // 2.25：熄火但也没拿到电量续航（同样多为 B 账号未登录）→ 兜底提示
            VStack(alignment: .trailing, spacing: 4) {
                Text(llb.configured ? "暂无车况数据" : "未登录菱菱邦")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(UI.dim)
                Text("登录后可看电量/续航")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim.opacity(0.7))
            }
        }
    }

    /// 2.23：读数数值放大到与状态大字同级（30pt 加粗），标签同步放大到 13pt 并居中，
    /// 解决「数值放大后小标签比例失调、看着怪」的问题。
    private func heroStat(_ value: String, _ unit: String, _ label: String) -> some View {
        VStack(alignment: .center, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                Text(value)
                    .font(.system(size: 30, weight: .bold))
                    .tracking(-0.6)
                    .foregroundColor(UI.text)
                Text(unit)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(UI.dim)
            }
            Text(label)
                .font(.system(size: 13))
                .foregroundColor(UI.dim)
        }
    }

    // MARK: 1.65 主界面下拉刷新（iOS 14 没有原生 .refreshable，自绘）

    /// 下拉进度：探针在内容最顶部，下拉时 minY 变大；首次静止位置作为基准。
    private func handlePull(_ y: CGFloat) {
        if pullBase == nil {
            pullBase = y
            return
        }
        let d = y - (pullBase ?? 0)
        if pullFired && e.refreshing {
            if pullY != 0 { pullY = 0 }
            pullArmed = false
            return
        }
        if d > 6 {
            let v = min(d, 88)
            if abs(v - pullY) > 0.5 { pullY = v }
            if d >= 64 {
                if !pullArmed {
                    pullArmed = true
                    Haptic.tap()
                }
            } else if d < 56 {
                pullArmed = false
            }
        } else {
            let fire = pullArmed && !e.refreshing
            pullY = 0
            pullArmed = false
            if fire { startPullRefresh() }
        }
    }

    /// 松手后真正去读车辆数据：与底部「刷新车辆状态」按钮走同一条 manualRefresh。
    private func startPullRefresh() {
        guard !e.refreshing else { return }
        pullDone = false
        pullDoneSeq += 1
        pullFired = true
        e.log("▶ 下拉刷新")
        e.manualRefresh()
        // 1.87：下拉也顺手刷新一次菱菱邦车况（有登录才刷；卡片里走一次性提交，不会闪）
        if llb.configured && !llb.loading {
            llb.refresh()
        }
    }

    private var pullProbe: some View {
        GeometryReader { geo in
            Color.clear.preference(key: PullOffsetKey.self,
                                   value: geo.frame(in: .named("mainScroll")).minY)
        }
        .frame(height: 0)
    }

    private var pullIndicatorHeight: CGFloat {
        if pullFired && e.refreshing { return 40 }
        if pullDone { return 40 }
        return min(max(pullY, 0), 56)
    }

    /// 顶部已经有图标了，把结论里的「✓ / ✗」前缀去掉，避免重复。
    private func stripPullNote(_ s: String) -> String {
        var t = s
        for p in ["✓ ", "✗ ", "✓", "✗"] {
            if t.hasPrefix(p) { t = String(t.dropFirst(p.count)); break }
        }
        return t.trimmingCharacters(in: .whitespaces)
    }

    private var pullMessage: String {
        if pullFired && e.refreshing {
            let t = stripPullNote(e.refreshNote)
            return t.isEmpty ? "正在刷新车辆数据…" : t
        }
        if pullDone {
            let t = stripPullNote(e.refreshNote)
            return t.isEmpty ? "刷新完成" : t
        }
        return pullArmed ? "松开刷新车辆数据" : "下拉刷新车辆数据"
    }

    private var pullMessageColor: Color {
        if pullDone {
            if e.refreshNote.hasPrefix("✓") { return UI.ok }
            if e.refreshNote.hasPrefix("✗") { return UI.warn }
        }
        return pullArmed ? UI.accent : UI.dim
    }

    @ViewBuilder
    private var pullIndicator: some View {
        if (pullFired && e.refreshing) || pullDone || pullY > 2 {
            HStack(spacing: 6) {
                if pullFired && e.refreshing {
                    ProgressView()
                        .progressViewStyle(CircularProgressViewStyle(tint: UI.dim))
                } else if pullDone {
                    Image(systemName: e.refreshNote.hasPrefix("✗")
                          ? "xmark.circle.fill" : "checkmark.circle.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(pullMessageColor)
                } else {
                    Image(systemName: "arrow.down")
                        .font(.system(size: 11, weight: .semibold))
                        .rotationEffect(.degrees(pullArmed ? 180 : 0))
                        .animation(.easeInOut(duration: 0.16))
                }
                Text(pullMessage)
                    .font(.system(size: 12, weight: .medium))
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
            .foregroundColor(pullMessageColor)
            .frame(maxWidth: .infinity)
            .frame(height: pullIndicatorHeight)
            .opacity(((pullFired && e.refreshing) || pullDone)
                     ? 1 : Double(min(1, max(0, pullY / 34))))
            .padding(.horizontal, 20)
        }
    }

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    pullProbe
                    pullIndicator
                    heroBlock
                    metricsBlock
                    actionBlock
                    miniBlock
                    llbBlock
                    footer
                }
                .padding(.bottom, 26)
            }
            .coordinateSpace(name: "mainScroll")
            .onPreferenceChange(PullOffsetKey.self) { y in
                handlePull(y)
            }
            .onChange(of: e.refreshing) { now in
                if now {
                    pullDone = false
                    pullDoneSeq += 1
                } else if pullFired {
                    pullFired = false
                    pullDone = true
                    pullDoneSeq += 1
                    let seq = pullDoneSeq
                    DispatchQueue.main.asyncAfter(deadline: .now() + 3.2) {
                        if pullDoneSeq == seq && !e.refreshing { pullDone = false }
                    }
                }
            }
            .background(UI.bg.ignoresSafeArea())
            // 2.48：充电详情满屏（fullScreenCover 跨 iOS 14 生效，sheet 在低版本只能半屏）
            .fullScreenCover(isPresented: $llb.showChargeSheet) {
                ChargeDetailSheet().appTheme()
            }
            .navigationTitle("")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Text("五菱控车")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundColor(UI.text)
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        Haptic.tap()
                        showSettings = true
                    } label: {
                        Image(systemName: "gearshape.fill")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundColor(UI.dim)
                    }
                    .accessibilityLabel("设置")
                }
            }
            .sheet(isPresented: $showSettings) {
                SettingsView().environmentObject(e)
            }
            .sheet(isPresented: $showEnergy) {
                EnergyView().environmentObject(llb).appTheme()
            }
        }
        .navigationViewStyle(.stack)
        .fullScreenCover(isPresented: $showMapPage) {
            MapPage(isPresented: $showMapPage)
                .environmentObject(e)
        }
    }

    // MARK: 状态区（无卡片）

    private var heroBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            // 2.31：原「车机在线 + 方向」这一行已收纳到下方 metricsBlock 的第三格，
            // 这里不再单独显示，直接进入大字状态区。

            HStack(alignment: .center, spacing: 11) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(alignment: .center, spacing: 11) {
                        Circle()
                            .fill(armedColor)
                            .frame(width: 8, height: 8)
                            .padding(.leading, 1)
                        armedLabel
                    }
                    speedSnapshotNote
                }
                Spacer(minLength: 6)
                heroReadout
            }
            .padding(.top, 6)

            if let c = carCoord {
                miniMapBlock(c)
                    .padding(.top, 15)
            } else if !e.placeText.isEmpty {
                // 还没拿到车辆坐标：退回成一行地址文字，点一下仍可尝试打开地图页
                Button(action: { toggleMap() }) {
                    HStack(spacing: 6) {
                        Image(systemName: "mappin")
                            .font(.system(size: 13))
                            .foregroundColor(UI.dim)
                        Text(e.placeText)
                            .font(.system(size: 13))
                            .foregroundColor(UI.text)
                            .lineLimit(1)
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundColor(UI.dim.opacity(0.55))
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(PlainButtonStyle())
                .padding(.top, 15)
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 12)
    }

    /// 1.62：小地图。静态预览（不接管手势），底部压一条地址栏；整块可点，进全屏地图页。
    private func miniMapBlock(_ c: (lat: Double, lng: Double)) -> some View {
        let name = e.devName.isEmpty ? "我的车" : e.devName
        let place = e.placeText.isEmpty ? "查看车辆位置" : e.placeText
        return Button(action: { toggleMap() }) {
            ZStack(alignment: .topTrailing) {
                ZStack(alignment: .bottom) {
                    MiniMapView(lat: c.lat, lng: c.lng, title: name)
                        .frame(height: 120)
                        .frame(maxWidth: .infinity)

                    HStack(spacing: 6) {
                        Image(systemName: "mappin")
                            .font(.system(size: 12))
                            .foregroundColor(UI.dim)
                        Text(place)
                            .font(.system(size: 12))
                            .foregroundColor(UI.text)
                            .lineLimit(1)
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(UI.dim.opacity(0.6))
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 9)
                    .background(UI.card.opacity(0.92))
                }

                // 2.32：车机状态点 —— 只留圆点（在线绿/到期黄/离线灰），不带文字。
                if let d = gsmCellDot {
                    Circle()
                        .fill(d)
                        .frame(width: 8, height: 8)
                        .overlay(
                            Circle().stroke(UI.card, lineWidth: 1.5)
                        )
                        .padding(9)
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(UI.line, lineWidth: 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
        .accessibilityLabel(place)
    }

    // MARK: 三格指标（细线分隔）

    private var metricsBlock: some View {
        VStack(spacing: 0) {
            Rectangle().fill(UI.line).frame(height: 1)
            HStack(spacing: 0) {
                // 2.32：第一格 = 蓝牙，单行「蓝牙 ● -58dBm」。
                //   点颜色表示连接状态：绿=已连接 / 灰=未连接。
                bleCell
                metricDivider
                // 2.32：第二格 = 刷新（合并底部「刷新车辆状态」+ 车辆信息卡 ↻），
                //   点一下走 e.manualRefresh()（内部已双账号全刷新）。
                refreshCell
                metricDivider
                // 2.30：第三格 = 充电状态（快充/慢充 · 剩余时间），副标签动态互补。
                // 2.31：点这格弹「充电详情」。
                // 2.32：改成单行「充电 ● 状态」，与蓝牙格对称。
                chargeCell
            }
            Rectangle().fill(UI.line).frame(height: 1)
        }
        .padding(.horizontal, 20)
        .padding(.top, 12)
    }

    /// 2.32：充电格单行排版 ——「充电 ● 状态」，圆点夹在文字与状态之间。
    ///   点整格弹「充电详情」。圆点：绿=充电中 / 黄=已插枪 / 灰=未插枪。
    private var chargeCell: some View {
        HStack(spacing: 5) {
            Text(chargeHeadText)
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(UI.text)
                .lineLimit(1)
            Circle()
                .fill(chargeStateDot ?? UI.dim.opacity(0.55))
                .frame(width: 5, height: 5)
            Text(chargeStateText)
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(UI.text)
                .lineLimit(1)
                .minimumScaleFactor(0.72)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, 16)
        .padding(.vertical, 8)
        .contentShape(Rectangle())
        .onTapGesture {
            llb.showChargeSheet = true
        }
    }

    /// 2.32：蓝牙格两行排版 —— 第一行「蓝牙 ● -58dBm」，第二行小字显示提醒信息
    ///   （⚠警告 / 操作结果 / 刷新结论，优先级同 heroNote）。圆点夹在文字与信号之间。
    private var bleCell: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 5) {
                Text(bleCellText)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(UI.text)
                    .lineLimit(1)
                Circle()
                    .fill(e.connected ? UI.ok : UI.dim.opacity(0.55))
                    .frame(width: 5, height: 5)
                Text(bleSignalLabel)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(UI.text)
                    .lineLimit(1)
                    .minimumScaleFactor(0.72)
            }
            if let n = heroNote {
                Text(n.text)
                    .font(.system(size: 10))
                    .foregroundColor(n.color)
                    .lineLimit(2)
                    .minimumScaleFactor(0.75)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 8)
        .contentShape(Rectangle())
    }

    /// 2.32：第二格刷新按钮，居中竖排两行时间（车机 / 车控）。
    ///   整格就是一个大按钮，点一下触发 e.manualRefresh()（双账号全刷新）。
    ///   2.32：刷新时两行时间不消失、不被「读取中…」替换，只把颜色变淡提示「正在刷新」，
    ///   读完恢复常色。无顶部图标，与左右格视觉一致。
    private var refreshCell: some View {
        Button(action: {
            Haptic.tap()
            e.manualRefresh()
        }) {
            VStack(alignment: .center, spacing: 2) {
                if !gsmTimeText.isEmpty {
                    Text("车机 \(gsmTimeText)")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundColor(e.refreshing ? UI.dim : UI.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                }
                if !llbTimeText.isEmpty {
                    Text("车控 \(llbTimeText)")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundColor(e.refreshing ? UI.dim : UI.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.leading, 16)
            .padding(.vertical, 6)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
        .accessibilityLabel("刷新车辆状态")
    }

    private var metricDivider: some View {
        Rectangle()
            .fill(UI.line)
            .frame(width: 1)
            .padding(.vertical, 7)
            .padding(.leading, 14)
    }

    // MARK: 主操作

    private var actionBlock: some View {
        HStack(spacing: 10) {
            BigButton(title: (e.acting && e.actingDir == 1) ? "开锁中…" : "开锁",
                      icon: "",
                      kind: .primary,
                      busy: e.acting && e.actingDir == 1,
                      lockOpen: true) {
                e.manual(unlock: true)
            }
            BigButton(title: (e.acting && e.actingDir == 2) ? "锁车中…" : "锁车",
                      icon: "",
                      kind: .danger,
                      busy: e.acting && e.actingDir == 2,
                      lockOpen: false) {
                e.manual(unlock: false)
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 12)
    }

    // MARK: 次要操作（灰色图标条）

    private var canNet: Bool { return e.chMode != Logic.MODE_BLE }

    private var miniBlock: some View {
        HStack(spacing: 0) {
            miniButton(title: e.engineBusy == "start" ? "启动中…" : "一键启动",
                       icon: "power",
                       enabled: canNet && e.engineBusy.isEmpty) {
                engineStart = true
                showEngine = true
            }
            miniButton(title: e.engineBusy == "stop" ? "熄火中…" : "熄火",
                       icon: "power.circle",
                       enabled: canNet && e.engineBusy.isEmpty) {
                engineStart = false
                showEngine = true
            }
            // 2.22：把「网络开锁/网络锁车」两个小按钮替换成「自动模式」开关，
            // 与设置页「自动靠近开锁 / 离开落锁」是同一个总开关（主页快捷入口，双向联动）。
            // 2.25：标题从「自动开锁」改成「自动模式」——它管的是整个自动模式
            // （靠近开锁 + 离开锁车 + 兜底扫描），不只是「自动开锁」这一项，名实相符。
            miniToggle(title: "自动模式",
                       icon: e.running ? "bolt.circle.fill" : "bolt.circle",
                       isOn: Binding(get: { e.running },
                                     set: { on in if on { e.start() } else { e.stop() } }))
            // 2.33：把原来的「已开启/已关闭」状态格换成「能耗统计」入口。
            //   自动模式的开关状态已由 miniToggle 变色体现（开启时图标变蓝、文字变亮）。
            miniButton(title: "能耗统计",
                       icon: "bolt.circle.fill",
                       enabled: true,
                       iconSize: 20,
                       iconColor: UI.ok) {
                showEnergy = true
            }
        }
        .padding(.horizontal, 10)
        .padding(.top, 2)
        .alert(isPresented: $showEngine) {
            Alert(
                title: Text(engineStart ? "远程启动车辆？" : "远程熄火？"),
                message: Text(engineStart
                              ? "请确认车停在安全位置、档位在 P 挡、周围没有人。启动后车辆会保持启动（READY）状态。"
                              : "行驶中下电会失去助力，请确认车已停稳。"),
                primaryButton: .destructive(Text(engineStart ? "启动" : "熄火")) {
                    if engineStart { e.startEngine() } else { e.stopEngine() }
                },
                secondaryButton: .cancel(Text("取消"))
            )
        }
    }

    private func miniButton(title: String, icon: String, enabled: Bool,
                            iconSize: CGFloat = 22,
                            iconColor: Color? = nil,
                            action: @escaping () -> Void) -> some View {
        Button(action: {
            Haptic.tap()
            action()
        }) {
            VStack(spacing: 7) {
                Image(systemName: icon)
                    .font(.system(size: iconSize, weight: .regular))
                    .frame(height: 24)
                    .foregroundColor(iconColor ?? (enabled ? UI.text.opacity(0.82) : UI.text.opacity(0.22)))
                Text(title)
                    .font(.system(size: 12.5))
                    .tracking(0.2)
                    .foregroundColor(enabled ? UI.dim : UI.dim.opacity(0.35))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
        .disabled(!enabled)
    }

    // 2.22：迷你开关（用于「自动靠近开锁」）。样式与 miniButton 一致，但带 on/off 状态，
    // 点击切换 e.start()/e.stop()。和设置页同一个开关，双向联动。
    private func miniToggle(title: String, icon: String, isOn: Binding<Bool>) -> some View {
        Button(action: {
            Haptic.tap()
            isOn.wrappedValue.toggle()
        }) {
            VStack(spacing: 7) {
                Image(systemName: icon)
                    .font(.system(size: 22, weight: .regular))
                    .frame(height: 24)
                    .foregroundColor(isOn.wrappedValue ? UI.accent : UI.text.opacity(0.22))
                Text(title)
                    .font(.system(size: 12.5))
                    .tracking(0.2)
                    .foregroundColor(isOn.wrappedValue ? UI.text.opacity(0.9) : UI.dim.opacity(0.35))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    // MARK: 1.84 车辆信息（菱菱邦 / 52Car 渠道）

    /// 次要操作条下方一张可点的「车辆信息」卡：3×3 九项 + 预约充电状态。
    /// 点进整页（VehicleInfoSheet）看详情、读车辆信息、设 / 取消预约。
    private var llbBlock: some View {
        VStack(spacing: 0) {
            Rectangle().fill(UI.line).frame(height: 1)
            VehicleInfoCard(onOpen: { showLLB = true })
                .padding(.vertical, 10)
        }
        .padding(.horizontal, 20)
        .padding(.top, 2)
        .sheet(isPresented: $showLLB) {
            VehicleInfoSheet()
        }
    }

    // MARK: 页脚

    private var footer: some View {
        Text("作者：胖胖胖 · 微信 zhengyongfu")
            .font(.system(size: 11))
            .foregroundColor(UI.dim.opacity(0.75))
            .frame(maxWidth: .infinity)
            .padding(.top, 2)
            .padding(.horizontal, 20)
    }
}

// MARK: - 内置地图（1.34）

/// App 内嵌的地图，用系统的 MapKit —— 不跳任何外部 App，也不需要额外 key。
///
/// 为什么不上高德 SDK：那要另申请「iOS 平台 Key」并绑定 bundle id，还要把
/// 几十兆的 framework 塞进无签名构建。系统地图在中国大陆用的本来就是高德
/// 数据，但坐标系是 GCJ-02，而车机给的是 GPS 原始坐标（WGS-84）——
/// **必须先用 MapGeo 换算一次**，否则图钉会偏五六百米（1.36 才修的就是这个）。
struct CarMapView: UIViewRepresentable {

    let lat: Double
    let lng: Double
    let title: String

    final class Coord {
        var lastLat = 0.0
        var lastLng = 0.0
    }

    func makeCoordinator() -> Coord {
        return Coord()
    }

    func makeUIView(context: Context) -> MKMapView {
        let mv = MKMapView()
        mv.isZoomEnabled = true
        mv.isScrollEnabled = true
        mv.isRotateEnabled = false
        mv.isPitchEnabled = false
        mv.showsCompass = false
        mv.showsUserLocation = false
        // 只留路网与地名，去掉商铺图标：这块只有 200 高，信息越少越好认
        mv.pointOfInterestFilter = .excludingAll
        return mv
    }

    func updateUIView(_ mv: MKMapView, context: Context) {
        let moved = abs(lat - context.coordinator.lastLat) > 0.0001
            || abs(lng - context.coordinator.lastLng) > 0.0001
        // 车没动就不碰视野：用户刚把地图拖开看周边，下一次状态刷新不能把他拽回原点
        guard moved || mv.annotations.isEmpty else { return }
        context.coordinator.lastLat = lat
        context.coordinator.lastLng = lng
        // 传进来的是车机原始坐标（WGS-84），落地图前换一次，见 MapGeo.swift
        let p = MapGeo.display(lat: lat, lng: lng)
        let c = CLLocationCoordinate2D(latitude: p.latitude, longitude: p.longitude)
        if let a = mv.annotations.first as? MKPointAnnotation {
            a.coordinate = c
            a.title = title
        } else {
            let a = MKPointAnnotation()
            a.coordinate = c
            a.title = title
            mv.addAnnotation(a)
        }
        if moved || mv.region.span.latitudeDelta == 0 {
            mv.setRegion(MKCoordinateRegion(center: c,
                                            latitudinalMeters: 500,
                                            longitudinalMeters: 500),
                         animated: false)
        }
    }
}

// MARK: - 主页小地图（1.62）

/// 主页上的静态小地图：只负责「一眼看见车在哪」，不接手势、不能拖。
///
/// 和全屏地图页共用 `MapGeo.display`（WGS-84 → GCJ-02）与 `CarPinView` 车标，
/// 避免出现「小图上偏五百米、大图对」的两套坐标。
/// 刷新节流：只有车坐标真的变了才动视野，否则每拍状态刷新都会让地图重绘/闪一下。
struct MiniMapView: UIViewRepresentable {

    let lat: Double
    let lng: Double
    let title: String

    final class Coord: NSObject, MKMapViewDelegate {
        var lastLat = Double.nan
        var lastLng = Double.nan
        var lastName = ""
        var pin: CarPoint?

        func mapView(_ mapView: MKMapView, viewFor annotation: MKAnnotation) -> MKAnnotationView? {
            guard let p = annotation as? CarPoint else { return nil }
            let id = "miniCarPin"
            if let v = mapView.dequeueReusableAnnotationView(withIdentifier: id) as? CarPinView {
                v.annotation = p
                return v
            }
            return CarPinView(annotation: p, reuseIdentifier: id)
        }
    }

    func makeCoordinator() -> Coord {
        return Coord()
    }

    func makeUIView(context: Context) -> MKMapView {
        let mv = MKMapView()
        mv.delegate = context.coordinator
        // 整块外面是 SwiftUI Button：地图自己不接触摸，点击才会落到按钮上
        mv.isUserInteractionEnabled = false
        mv.isZoomEnabled = false
        mv.isScrollEnabled = false
        mv.isRotateEnabled = false
        mv.isPitchEnabled = false
        mv.showsCompass = false
        mv.showsScale = false
        mv.showsUserLocation = false
        mv.showsBuildings = true
        // 小图只留路网与地名，去掉商铺图标，越干净越好认
        mv.pointOfInterestFilter = .excludingAll
        return mv
    }

    func updateUIView(_ mv: MKMapView, context: Context) {
        let c = context.coordinator
        let first = (c.pin == nil)
        let moved = abs(lat - c.lastLat) > 0.0001 || abs(lng - c.lastLng) > 0.0001

        if first {
            let p = CarPoint(MapGeo.display(lat: lat, lng: lng), title)
            c.pin = p
            c.lastLat = lat
            c.lastLng = lng
            c.lastName = title
            mv.addAnnotation(p)
        } else if moved {
            c.pin?.coordinate = MapGeo.display(lat: lat, lng: lng)
            c.lastLat = lat
            c.lastLng = lng
        }

        if first || moved {
            let center = MapGeo.display(lat: lat, lng: lng)
            mv.setRegion(MKCoordinateRegion(center: center,
                                            latitudinalMeters: 520,
                                            longitudinalMeters: 520),
                         animated: false)
        }

        if c.lastName != title, let p = c.pin {
            c.lastName = title
            p.title = title
            (mv.view(for: p) as? CarPinView)?.setName(title)
        }
    }
}

/// 1.65：下拉刷新用的滚动偏移探针（内容顶部 minY）。只有一个探针，直接取最新值。
private struct PullOffsetKey: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = nextValue()
    }
}


// ==========================================================================
//  SXKC/UI/SettingsView.swift  ——  设置页与子页面
// ==========================================================================

// MARK: - 设置主页（1.60 极简）

/// 设置页重排：分组标题放到卡片外，卡片只保留细描边与分隔线；
/// 去掉彩色图标底块，图标统一用灰色线性符号。
struct SettingsView: View {
    @EnvironmentObject var e: AutoEngine
    @Environment(\.presentationMode) private var pm
    @AppStorage(StoreKey.theme) private var themeMode = ThemeMode.system.rawValue
    /// 1.84：菱菱邦第二账号状态（只用来给「车辆信息与充电」入口显示已连接 / 未设置）
    @ObservedObject var llb = LLBStore.shared
    @State private var showDiag = false
    /// 2.50：车辆状态历史查看弹层
    @State private var showStatusHistory = false
    /// 2.54：清空全部能耗与充电数据确认弹窗
    @State private var showClearEnergy = false

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    appearanceBlock
                    autoBlock
                    channelBlock
                    moreBlock
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 28)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Text("设置")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundColor(UI.text)
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("完成") { pm.wrappedValue.dismiss() }
                        .font(.system(size: 15))
                        .foregroundColor(UI.accent)
                }
            }
            .sheet(isPresented: $showDiag) {
                DiagView().environmentObject(e).appTheme()
            }
            .sheet(isPresented: $showStatusHistory) {
                StatusHistoryView()
            }
        }
        .navigationViewStyle(.stack)
        .accentColor(UI.accent)
        .preferredColorScheme((ThemeMode(rawValue: themeMode) ?? .system).scheme)
    }

    private func sectionLabel(_ t: String) -> some View {
        Text(t)
            .font(.system(size: 11, weight: .semibold))
            .tracking(1.1)
            .foregroundColor(UI.dim)
            .padding(.horizontal, 6)
            .padding(.top, 18)
            .padding(.bottom, 8)
    }

    private var hairline: some View {
        Rectangle().fill(UI.line).frame(height: 1)
    }

    // MARK: 外观

    private var appearanceBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            sectionLabel("外观")
            Card(padding: 12) {
                Picker("", selection: Binding(
                    get: { themeMode },
                    set: { v in
                        Haptic.tap()
                        themeMode = v
                    }
                )) {
                    ForEach(ThemeMode.allCases) { m in
                        Text(m.title).tag(m.rawValue)
                    }
                }
                .pickerStyle(SegmentedPickerStyle())
            }
        }
    }

    // MARK: 自动模式

    private var autoBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            sectionLabel("自动模式")
            Card(padding: 14) {
                VStack(alignment: .leading, spacing: 0) {
                    ToggleRow(title: "自动靠近开锁 / 离开落锁",
                              hint: "蓝牙优先：连上车机就判开锁；断开后离开满 \(Store.shared.awaySeconds) 秒才锁车，不取 GPS",
                              isOn: Binding(get: { e.running }, set: { on in
                                  if on { e.start() } else { e.stop() }
                              }))
                    hairline
                    ToggleRow(title: "自动刷新车辆状态",
                              hint: "蓝牙断着时每 5 分钟查一次；连着靠状态帧刷新，不联网",
                              isOn: Binding(get: { e.autoRefreshEnabled },
                                            set: { e.setAutoRefresh($0) }))
                    hairline
                    ToggleRow(title: "状态推送（实时）",
                              hint: "订阅车机推送，车一上报立刻更新；关掉退回 5 分钟自动刷新",
                              isOn: Binding(get: { e.liveLinkOn },
                                            set: { e.setLiveLink($0) }))
                    hairline
                    ToggleRow(title: "连上即开",
                              hint: "一连上就下发开锁，不等信号强度；首个读数弱于 -85dBm 则不开",
                              isOn: Binding(get: { e.connectUnlockEnabled },
                                            set: { e.setConnectUnlock($0) }))
                    hairline
                    if e.chMode == Logic.MODE_SMART {
                        ToggleRow(title: "双通道竞速（自动触发）",
                                  hint: "自动指令蓝牙与网络同时发；手动点击始终双通道，不受此开关影响",
                                  isOn: Binding(get: { e.raceEnabled }, set: { e.setRace($0) }))
                        hairline
                    }
                    ToggleRow(title: "通知与震动",
                              hint: "自动锁车、车门开关、上锁解锁、启动熄火的变化都发通知；开锁轻震",
                              isOn: Binding(get: { e.notifyEnabled }, set: { e.setNotify($0) }))
                    hairline
                    ToggleRow(title: "门没关好不锁车",
                              hint: "有门开着不下发锁车，关好后自动补锁",
                              isOn: Binding(get: { e.doorGuardEnabled }, set: { e.setDoorGuard($0) }))

                    if !e.liveNote.isEmpty {
                        Text(e.liveNote)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(e.liveNote.hasPrefix("推送") || e.liveNote.hasPrefix("轮询正常")
                                             ? UI.ok : UI.warn)
                            .padding(.top, 8)
                    }
                }
            }
        }
    }

    // MARK: 指令通道

    private var channelBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("指令通道")
                    .font(.system(size: 11, weight: .semibold))
                    .tracking(1.1)
                    .foregroundColor(UI.dim)
                Spacer()
                Text(Logic.modeName(e.chMode))
                    .font(.system(size: 11))
                    .foregroundColor(UI.accent)
            }
            .padding(.horizontal, 6)
            .padding(.top, 18)
            .padding(.bottom, 8)

            Card(padding: 12) {
                VStack(alignment: .leading, spacing: 8) {
                    Picker("", selection: Binding(
                        get: { e.chMode },
                        set: { e.setChMode($0) }
                    )) {
                        Text("智能").tag(Logic.MODE_SMART)
                        Text("仅蓝牙").tag(Logic.MODE_BLE)
                        Text("仅网络").tag(Logic.MODE_NET)
                    }
                    .pickerStyle(SegmentedPickerStyle())

                    Text(modeHint(e.chMode))
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    /// 通道模式的说明。三句话分别回答：为什么这样选、代价是什么。
    private func modeHint(_ m: Int) -> String {
        switch m {
        case Logic.MODE_BLE:
            return "一条网络指令都不发：最省流量，也不受云端抖动影响。代价是蓝牙连不上时这一笔就放弃，"
                + "离开判定完全靠「蓝牙断开够久」。"
        case Logic.MODE_NET:
            return "指令全走云端，人在车外也能用，但通常要 3~10 秒。蓝牙仍然连着 —— "
                + "车锁和门位只能从车机状态帧读，断了就没有判定依据。"
        default:
            return "蓝牙优先：够得着就本地下发（0.2 秒），够不着自动转网络；手动点击时蓝牙与网络同时发，谁先回算谁。"
        }
    }

    // MARK: 更多

    private var moreBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            sectionLabel("更多")
            Card(padding: 0) {
                VStack(spacing: 0) {
                    NavigationLink(destination: ParamSettingsView().environmentObject(e)) {
                        NavRow(icon: "slider.horizontal.3",
                               title: "距离与延时", value: "\(Store.shared.thr)dBm")
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    NavigationLink(destination: StatsSettingsView().environmentObject(e)) {
                        NavRow(icon: "chart.bar",
                               title: "开锁表现", value: "罚站率 / 通道")
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    // 2.02：使用日记与运行日志原本是两行 —— 它是同一份日志的两种视图，合成一页
                    NavigationLink(destination: DiaryLogsView().environmentObject(e)) {
                        NavRow(icon: "book.closed",
                               title: "使用日记与运行日志",
                               value: "给 AI 分析 · \(e.logs.count) 条")
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    NavigationLink(destination: WashSettingsView().environmentObject(e)) {
                        NavRow(icon: "drop",
                               title: "洗车 / 代客模式",
                               value: e.washText.isEmpty ? "未开启" : "暂停中")
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    NavigationLink(destination: AccountSettingsView().environmentObject(e)) {
                        NavRow(icon: "person.crop.circle",
                               title: "账号与版本", value: e.accountText)
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    // 1.84：B 账号（菱菱邦 / 52Car 渠道）：车辆信息 9 项 + 预约充电
                    // 2.02：菱菱邦账号的登录 / 切换统一收在这一页里；账号与版本只管五菱控车 A 账号
                    NavigationLink(destination: VehicleInfoSettingsView()) {
                        NavRow(icon: "bolt.car",
                               title: "车辆信息与充电",
                               value: llb.configured ? "菱菱邦 · 已连接" : "菱菱邦 · 未设置")
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    // 2.50：车辆保养记录 —— 手动记里程/项目/费用，本地保存
                    NavigationLink(destination: MaintenanceView()) {
                        NavRow(icon: "wrench.and.screwdriver",
                               title: "车辆保养记录",
                               value: "里程 / 项目 / 费用")
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    // 2.50：车辆状态历史 —— 本地长期保存的状态快照，从能耗统计页挪到设置里
                    Button {
                        Haptic.tap()
                        showStatusHistory = true
                    } label: {
                        NavRow(icon: "clock.arrow.circlepath",
                               title: "车辆状态历史",
                               value: "本地快照")
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    Button {
                        showDiag = true
                    } label: {
                        NavRow(icon: "waveform.path.ecg", title: "诊断")
                    }
                    .buttonStyle(PlainButtonStyle())
                    hairline
                    // 2.54：一键清空全部能耗与充电数据（能耗历史/充电记录/当日累计/里程快照/采样点）
                    Button {
                        showClearEnergy = true
                    } label: {
                        NavRow(icon: "trash",
                               title: "清空能耗与充电数据",
                               value: "从零重新统计")
                    }
                    .buttonStyle(PlainButtonStyle())
                }
                .padding(.horizontal, 14)
            }
        }
        .alert(isPresented: $showClearEnergy) {
            Alert(
                title: Text("清空全部能耗与充电数据？"),
                message: Text("会删除能耗历史、充电记录、当日里程/耗电/充电/费用累计、里程快照与状态采样。删除后不可恢复，统计从零重新累计。登录态、车辆信息、设置、保养记录不受影响。"),
                primaryButton: .destructive(Text("清空")) {
                    llb.clearAllEnergyData()
                },
                secondaryButton: .cancel(Text("取消"))
            )
        }
    }
}

// MARK: - 距离与延时（原 sliderCard）

struct ParamSettingsView: View {
    @EnvironmentObject var e: AutoEngine
    @State private var thr: Double = Double(Store.shared.thr)
    @State private var bleThr: Double = Double(Store.shared.bleLockThr)
    @State private var geoNear: Double = Store.shared.geoNearM
    @State private var selfUnlockSec: Double = Double(Store.shared.selfUnlockSec)

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Card {
                    VStack(alignment: .leading, spacing: 20) {
                        SectionTitle(text: "开锁门限")
                        SliderRow(title: "开锁信号门限",
                                  unit: " dBm",
                                  value: $thr,
                                  range: -95 ... -45,
                                  step: 1,
                                  hint: "主要判据。连着车机、信号强于此值就算「在车旁」，直接开锁。"
                                      + "这个值比定位准得多：贴车约 -55~-70，隔一堵墙就掉到 -85 以下。")
                        SliderRow(title: "蓝牙锁车最远信号",
                                  unit: " dBm",
                                  value: $bleThr,
                                  range: -95 ... -70,
                                  step: 1,
                                  hint: "信号弱于此值就算「蓝牙已经没了」，开始计时「离开多久」。"
                                      + "低于 -90 基本等于穿墙后的残留链路，不能当成人在车边。")
                    }
                }

                Card {
                    VStack(alignment: .leading, spacing: 18) {
                        SectionTitle(text: "离开与自锁")
                        VStack(alignment: .leading, spacing: 6) {
                            Text("离开判定：蓝牙断开满 \(Store.shared.awaySeconds) 秒")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundColor(UI.text)
                            Text("「蓝牙断开」就是人走开的证据，不需要 GPS。断开后立刻连上（下车开后备箱、"
                                + "在车边接个电话）会重新计时，所以不会刚下车就把车锁了。")
                                .font(.system(size: 11))
                                .foregroundColor(UI.dim)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        Divider().background(UI.line)

                        // 1.55：站车边反复开关锁的总闸
                        ToggleRow(title: "车辆自锁后自动开",
                                  hint: "车自己锁上后，允许在车边自动再开一次（每次到访一次）。"
                                      + "关掉它，车自锁后就不再自动开，必须拉门或用 App —— "
                                      + "这是「锁—开—锁—开」反复的物理保险。",
                                  isOn: Binding(get: { e.selfUnlockOn },
                                                set: { e.setSelfUnlock($0) }))

                        SliderRow(title: "自锁后等待",
                                  unit: " 秒",
                                  value: $selfUnlockSec,
                                  range: 1 ... 10,
                                  step: 1,
                                  hint: "车自己锁上后等这么久，再判断「要不要开」。"
                                      + "太短容易被车机回锁的瞬间骗到，太长你要在车边干等。"
                                      + "2 秒是默认值，和状态帧的 3 秒一拍刚好对上。")
                    }
                }

                Card {
                    VStack(alignment: .leading, spacing: 16) {
                        SectionTitle(text: "旧参数")
                        SliderRow(title: "靠近门限（不参与开锁）",
                                  unit: " 米",
                                  value: $geoNear,
                                  range: 5 ... 30,
                                  step: 1,
                                  hint: "1.28 起定位不再参与开锁判定，这一项留着只是给旧逻辑备用。"
                                      + "现在开锁只看蓝牙：要么「连上即开」，要么信号到门限。")
                    }
                }
            }
            .padding(16)
            .padding(.bottom, 20)
        }
        .background(UI.bg.ignoresSafeArea())
        .navigationTitle("距离与延时")
        .navigationBarTitleDisplayMode(.inline)
        .onChange(of: thr) { v in Store.shared.thr = Int(v) }
        .onChange(of: bleThr) { v in Store.shared.bleLockThr = Int(v) }
        .onChange(of: selfUnlockSec) { v in e.setSelfUnlockSec(v) }
        .onChange(of: geoNear) { v in
            Store.shared.geoNearM = v
            // 离开门限跟着走，保持「至少 2 倍」，否则死区会被挤没
            Store.shared.geoFarM = max(v * 2, v + 10)
        }
    }
}

// MARK: - 洗车 / 代客模式（原 washCard）

struct WashSettingsView: View {
    @EnvironmentObject var e: AutoEngine

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Card {
                    VStack(alignment: .leading, spacing: 12) {
                        SectionTitle(text: "洗车 / 代客模式")

                        Text("洗车、代客泊车时车辆会反复移动，自动判定就会不停开锁关锁。"
                            + "暂停期间只停自动逻辑，手动按钮照常可用；到点自动恢复。")
                            .font(.system(size: 12))
                            .foregroundColor(UI.dim)
                            .fixedSize(horizontal: false, vertical: true)

                        Text(e.washText.isEmpty ? "当前：未开启" : "当前：\(e.washText)")
                            .font(.system(size: 14, weight: .medium))
                            .foregroundColor(e.washText.isEmpty ? UI.dim : UI.ok)

                        HStack(spacing: 10) {
                            PillButton(title: "暂停 30 分钟",
                                       icon: "pause.fill",
                                       color: UI.accent) {
                                e.setWash(minutes: 30)
                            }
                            PillButton(title: "立即恢复",
                                       icon: "play.fill",
                                       color: UI.ok) {
                                e.setWash(minutes: 0)
                            }
                        }
                    }
                }
            }
            .padding(16)
        }
        .background(UI.bg.ignoresSafeArea())
        .navigationTitle("洗车 / 代客模式")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - 开锁表现（原 statsCard）

struct StatsSettingsView: View {
    @EnvironmentObject var e: AutoEngine

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            SectionTitle(text: "开锁表现")
                            Spacer()
                            Button("清空") { e.resetStats() }
                                .font(.system(size: 12))
                                .foregroundColor(UI.dim)
                        }

                        Text(e.statsText.isEmpty ? Stats.summary() : e.statsText)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundColor(UI.text)
                            .fixedSize(horizontal: false, vertical: true)

                        Text("罚站率 =（超过 3 秒才开 + 没开成）/ 总次数。行业参考：UWB 约 1%，纯蓝牙约 10%。只统计自动开锁。")
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .padding(16)
        }
        .background(UI.bg.ignoresSafeArea())
        .navigationTitle("开锁表现")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - 运行日志（原 consoleCard，改为整页）

struct LogSettingsView: View {
    @EnvironmentObject var e: AutoEngine
    /// 2.02：嵌在「使用日记与运行日志」合并页里时为 true
    var embedded: Bool = false

    private var lines: [String] {
        return Array(e.logs.suffix(200))
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        ForEach(lines.indices, id: \.self) { i in
                            Text(lines[i])
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(logColor(lines[i]))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        Color.clear.frame(height: 1).id("logBottom")
                    }
                    .padding(16)
                }
                .onChange(of: e.logs.count) { _ in
                    proxy.scrollTo("logBottom", anchor: .bottom)
                }
            }
            HStack {
                Text("显示最近 \(lines.count) 条 · 共 \(e.logs.count) 条")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                Spacer()
                // 2.02：只清内存里的实时日志，落盘记录（日记的来源）要清得去「诊断 → 删除落盘日志文件」
                Button("清空显示") {
                    e.clearLog()
                }
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(UI.bad)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(UI.card)
        }
        .background(UI.bg.ignoresSafeArea())
        .navigationTitle(embedded ? "使用日记与运行日志" : "运行日志")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func logColor(_ s: String) -> Color {
        if s.contains("✗") { return UI.bad }
        if s.contains("✓") { return UI.ok }
        if s.contains("◇") || s.contains("▶") { return UI.accent }
        if s.contains("⚠︎") { return UI.warn }
        return UI.text.opacity(0.82)
    }
}

// MARK: - 账号与版本（原 accountCard + 高德 key 隐藏入口）

struct AccountSettingsView: View {
    @EnvironmentObject var e: AutoEngine
    @State private var showLogout = false
    @State private var showAmapKey = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Card {
                    VStack(alignment: .leading, spacing: 12) {
                        SectionTitle(text: "五菱控车账号")

                        HStack(alignment: .center) {
                            Text(e.accountText.isEmpty ? "未登录" : e.accountText)
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundColor(UI.text)
                            Spacer()
                            Button {
                                showLogout = true
                            } label: {
                                Text("退出登录")
                                    .font(.system(size: 13, weight: .medium))
                                    .foregroundColor(UI.bad)
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 7)
                                    .background(
                                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                                            .stroke(UI.bad.opacity(0.45), lineWidth: 1)
                                    )
                            }
                        }

                        Text("换账号请先退出登录。已记住的车机会保留，不用重新配对。")
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                            .fixedSize(horizontal: false, vertical: true)

                        // 2.02：把两个账号体系说清楚，避免把菱菱邦账号当成控车 / 蓝牙账号
                        Text("这里只管五菱控车（A 账号）：蓝牙车机、自动开关锁、远程控车都用它。"
                            + "菱菱邦账号（只看车辆信息 / 充电 / 预约，没有蓝牙功能）是另一套，"
                            + "在「设置 → 车辆信息与充电」里单独登录和切换，两边互不影响。")
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                Card {
                    VStack(alignment: .leading, spacing: 12) {
                        SectionTitle(text: "关于")

                        Text(MainView.versionText)
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim.opacity(0.8))
                            // 1.33：隐藏入口。长按 1.2 秒展开 / 收起「高德 Key」。
                            // 平时不显示，避免设置页被一串 32 位字符占着。
                            .onLongPressGesture(minimumDuration: 1.2) {
                                withAnimation { showAmapKey.toggle() }
                                if !showAmapKey { UIApplication.shared.sendAction(
                                    #selector(UIResponder.resignFirstResponder),
                                    to: nil, from: nil, for: nil) }
                            }
                            .contentShape(Rectangle())

                        if showAmapKey {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack(spacing: 8) {
                                    Text("高德 Key")
                                        .font(.system(size: 14, weight: .medium))
                                        .foregroundColor(UI.text)
                                    Spacer(minLength: 8)
                                    Text(Store.shared.amapKeyIsBuiltin ? "内置" : "已自定义")
                                        .font(.system(size: 11))
                                        .foregroundColor(Store.shared.amapKeyIsBuiltin ? UI.dim : UI.ok)
                                }
                                TextField("留空使用内置 key", text: Binding(
                                    get: { Store.shared.str(StoreKey.amapKey) },
                                    set: {
                                        Store.shared.put(StoreKey.amapKey, $0)
                                        e.resetPlaceCache()
                                    }))
                                    .font(.system(size: 12))
                                    .multilineTextAlignment(.trailing)
                                    .foregroundColor(UI.dim)
                                    // iOS 14 兼容：不能用 textInputAutocapitalization（15+）
                                    .autocapitalization(.none)
                                    .disableAutocorrection(true)
                                Text("只用于「经纬度 → 地名」，不上传任何车辆信息。清空这一栏就恢复内置 key。")
                                    .font(.system(size: 11))
                                    .foregroundColor(UI.dim)
                                    .fixedSize(horizontal: false, vertical: true)

                                Divider().background(UI.line).padding(.vertical, 2)

                                // 1.36：万一某台车机给的本来就不是 WGS-84，校正后反而偏，
                                // 这里能立刻关掉，不用等新版。默认开。
                                ToggleRow(title: "坐标校正",
                                          hint: "车机给的是 GPS 原始坐标，地图要火星坐标。正常情况保持开启。",
                                          isOn: Binding(
                                            get: { Store.shared.flag(StoreKey.coordFix, true) },
                                            set: {
                                                Store.shared.putFlag(StoreKey.coordFix, $0)
                                                e.resetPlaceCache()
                                                e.log($0 ? "▶ 坐标校正：开（WGS-84 → GCJ-02）"
                                                         : "· 坐标校正：关（按原样显示）")
                                            }))
                            }
                        }
                    }
                }
            }
            .padding(16)
        }
        .background(UI.bg.ignoresSafeArea())
        .navigationTitle("账号与版本")
        .navigationBarTitleDisplayMode(.inline)
        .actionSheet(isPresented: $showLogout) {
            ActionSheet(
                title: Text("退出登录"),
                message: Text("当前账号 \(e.accountText)\n\n"
                    + "退出后会关闭自动模式、断开蓝牙并清除登录信息，下次使用要重新输入密码。"),
                buttons: [
                    .destructive(Text("退出登录")) { e.logout() },
                    .cancel(Text("取消"))
                ]
            )
        }
    }
}

// MARK: - 菱菱邦账号切换（2.02 从「账号与版本」移到这里，和车辆信息放一起）

/// 菱菱邦（B 账号）多账号槽位：账号一 / 账号二…点一下切换，不用重输密码。
///
/// 2.02 从「设置 → 账号与版本」挪到「设置 → 车辆信息与充电」里：
/// 菱菱邦是另一套账号体系（只读车况 / 充电 / 预约，**没有蓝牙与控车**），
/// 不能和五菱控车 A 账号（蓝牙车机、自动开关锁）混在同一个账号页里；
/// 之前「账号与版本」和「车辆信息与充电」两处都能配菱菱邦账号，也重复了。
struct LLBSlotManagerCard: View {
    @ObservedObject var llb = LLBStore.shared
    @State private var slots: [LLBSlot] = Store.shared.llbSlots
    @State private var editingSlot: LLBSlot?
    @State private var switchingId = 0

    /// 读最新槽位；若「当前槽」和本机手机号 / 登录态已经对不上就清掉当前标记
    private func reloadSlots() {
        let arr = Store.shared.llbSlots
        slots = arr
        let aid = Store.shared.llbActiveSlot
        if aid != 0 {
            let m = Store.shared.llbMobile
            let ok = llb.configured && arr.contains(where: { $0.id == aid && $0.mobile == m })
            if !ok { Store.shared.llbActiveSlot = 0 }
        }
    }

    private func isActiveSlot(_ s: LLBSlot) -> Bool {
        return llb.configured && Store.shared.llbActiveSlot == s.id
            && Store.shared.llbMobile == s.mobile
    }

    private func switchTo(_ s: LLBSlot) {
        guard !llb.loggingIn else { return }
        if Keychain.get(Keychain.slotPasswordKey(s.id)).isEmpty {
            // 密码没存（比如清过）→ 直接打开编辑让用户补一次
            editingSlot = s
            return
        }
        switchingId = s.id
        llb.loginError = ""
        llb.switchToSlot(id: s.id) { _ in
            switchingId = 0
            reloadSlots()
        }
    }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                SectionTitle(text: "菱菱邦账号切换")

                Text("把常用账号存成「账号一 / 账号二」，换车时点「切换」即可，不用再输手机号和密码。")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .fixedSize(horizontal: false, vertical: true)

                VStack(spacing: 0) {
                    ForEach(slots) { s in
                        if s.id != slots.first?.id {
                            Rectangle().fill(UI.line).frame(height: 1)
                        }
                        slotRow(s)
                    }
                }

                if !llb.loginError.isEmpty {
                    Text("✗ " + llb.loginError)
                        .font(.system(size: 11))
                        .foregroundColor(UI.warn)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Text("菱菱邦账号只用于车辆信息 / 充电 / 预约，没有蓝牙、不能开锁锁车；五菱控车 A 账号、蓝牙车机、自动开关锁都和它无关，在「账号与版本」里单独管。密码只存系统 Keychain，不写日志。")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onAppear { reloadSlots() }
        .onChange(of: llb.token) { _ in reloadSlots() }
        .sheet(item: $editingSlot) { s in
            LLBSlotEditView(slot: s, onSaved: { reloadSlots() })
        }
    }

    /// 一行账号槽：账号一/二 + 备注、手机号脱敏、当前标记、切换 / 编辑
    @ViewBuilder
    private func slotRow(_ s: LLBSlot) -> some View {
        let active = isActiveSlot(s)
        let hasMobile = !s.mobile.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasPwd = !Keychain.get(Keychain.slotPasswordKey(s.id)).isEmpty
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(s.displayName)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(UI.text)
                        .lineLimit(1)
                    if active {
                        Text("当前")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(UI.ok)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(UI.ok.opacity(0.14)))
                    }
                }
                if !hasMobile {
                    Text("未设置")
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                } else {
                    Text("手机 " + LLBStore.maskMobile(s.mobile) + (hasPwd ? " · 密码已保存" : " · 未存密码"))
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 4)

            Button {
                Haptic.tap()
                editingSlot = s
            } label: {
                Text("编辑")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(UI.accent)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .stroke(UI.accent.opacity(0.35), lineWidth: 1)
                    )
            }
            .buttonStyle(PlainButtonStyle())

            if !active {
                if hasMobile {
                    Button {
                        Haptic.tap()
                        switchTo(s)
                    } label: {
                        Text(switchingId == s.id ? "切换中…" : "切换")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill((llb.loggingIn && switchingId == s.id) ? UI.dim : UI.accent)
                            )
                    }
                    .buttonStyle(PlainButtonStyle())
                    .disabled(llb.loggingIn)
                } else {
                    Button {
                        Haptic.tap()
                        editingSlot = s
                    } label: {
                        Text("设置")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(UI.accent)
                            )
                    }
                    .buttonStyle(PlainButtonStyle())
                }
            }
        }
        .padding(.vertical, 9)
    }
}

/// 1.96：编辑一个菱菱邦账号槽（备注名 / 手机号 / 密码）。密码只存系统 Keychain。
struct LLBSlotEditView: View {
    let base: LLBSlot
    var onSaved: () -> Void
    @Environment(\.presentationMode) private var pm
    @State private var name: String
    @State private var mobile: String
    @State private var password: String
    @State private var err = ""

    init(slot: LLBSlot, onSaved: @escaping () -> Void) {
        self.base = slot
        self.onSaved = onSaved
        _name = State(initialValue: slot.name)
        _mobile = State(initialValue: slot.mobile)
        _password = State(initialValue: Keychain.get(Keychain.slotPasswordKey(slot.id)))
    }

    private var canSave: Bool {
        return !mobile.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !password.isEmpty
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text("账号\(LLBSlot.cn(base.id))")
                        .font(.system(size: 22, weight: .bold))
                        .foregroundColor(UI.text)
                    Spacer()
                    Button("关闭") { pm.wrappedValue.dismiss() }
                        .font(.system(size: 15))
                        .foregroundColor(UI.accent)
                }
                .padding(.top, 8)

                Card {
                    VStack(alignment: .leading, spacing: 12) {
                        SectionTitle(text: "保存菱菱邦账号")
                        Text("这里的手机号 + 密码就是菱菱邦（车辆信息 / 充电 / 预约）用的那个账号；它没有蓝牙与控车功能，和五菱控车 A 账号互不相干。")
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                            .fixedSize(horizontal: false, vertical: true)

                        fieldBox {
                            TextField("备注名（如 A车 / B车，可空）", text: $name)
                                .font(.system(size: 14))
                                .foregroundColor(UI.text)
                                .accentColor(UI.accent)
                        }
                        fieldBox {
                            TextField("手机号", text: $mobile)
                                .keyboardType(.numberPad)
                                .textContentType(.telephoneNumber)
                                .font(.system(size: 14))
                                .foregroundColor(UI.text)
                                .accentColor(UI.accent)
                        }
                        fieldBox {
                            SecureField("密码", text: $password)
                                .textContentType(.password)
                                .font(.system(size: 14))
                                .foregroundColor(UI.text)
                                .accentColor(UI.accent)
                        }

                        if !err.isEmpty {
                            Text("✗ " + err)
                                .font(.system(size: 12))
                                .foregroundColor(UI.warn)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        PillButton(title: "保存", icon: "checkmark.circle",
                                   color: UI.accent, enabled: canSave) {
                            save()
                        }
                        .opacity(canSave ? 1 : 0.5)

                        if !base.mobile.isEmpty {
                            Button {
                                clearSlot()
                            } label: {
                                Text("清空这个账号")
                                    .font(.system(size: 13, weight: .medium))
                                    .foregroundColor(UI.bad)
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 40)
                            }
                            .buttonStyle(PlainButtonStyle())
                        }
                    }
                }

                Text("密码只保存在系统 Keychain，不写进日志、不写进 UserDefaults。保存后回到设置页点「切换」就会用这组账号重新登录菱菱邦。")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 4)
            }
            .padding(16)
        }
        .background(UI.bg.ignoresSafeArea())
    }

    private func fieldBox<V: View>(@ViewBuilder _ content: () -> V) -> some View {
        content()
            .padding(.horizontal, 10)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(UI.cardHi)
            )
    }

    private func save() {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let m = mobile.trimmingCharacters(in: .whitespacesAndNewlines)
        let p = password
        guard !m.isEmpty, !p.isEmpty else {
            err = "手机号和密码都要填"
            return
        }
        var arr = Store.shared.llbSlots
        if let i = arr.firstIndex(where: { $0.id == base.id }) {
            arr[i].name = n
            arr[i].mobile = m
            Store.shared.llbSlots = arr
        }
        Keychain.set(p, for: Keychain.slotPasswordKey(base.id))
        // 如果改的正好是当前正在用的槽：手机号变了就不算「当前」；密码变了就同步给自动重登用
        if Store.shared.llbActiveSlot == base.id {
            if m == Store.shared.llbMobile {
                Keychain.set(p, for: Keychain.passwordKey)
            } else {
                Store.shared.llbActiveSlot = 0
            }
        }
        err = ""
        onSaved()
        pm.wrappedValue.dismiss()
    }

    private func clearSlot() {
        var arr = Store.shared.llbSlots
        if let i = arr.firstIndex(where: { $0.id == base.id }) {
            arr[i].name = ""
            arr[i].mobile = ""
            Store.shared.llbSlots = arr
        }
        Keychain.delete(Keychain.slotPasswordKey(base.id))
        if Store.shared.llbActiveSlot == base.id {
            // 只清账号槽记录，不断开当前菱菱邦登录
            Store.shared.llbActiveSlot = 0
        }
        onSaved()
        pm.wrappedValue.dismiss()
    }
}


// ==========================================================================
//  SXKC/UI/VehicleInfoView.swift  ——  车辆信息 9 项与预约充电页
// ==========================================================================

// MARK: - 1.84 车辆信息（菱菱邦 / 52Car 渠道）与预约充电

/// 截图里的 9 项，顺序与截图逐行一致：
/// 电池健康度 / 电池剩余度数 / 插枪状态 / 电池温度 / 电机温度 / 控制器温度 /
/// 小电瓶电压 / 当前电压 / 当前电流。
struct LLBItem {
    let label: String
    let unit: String
    /// 0 健康度 1 剩余度数 2 插枪 3 电池温 4 电机温 5 控制器温 6 小电瓶压 7 当前压 8 当前流
    let kind: Int

    static let all: [LLBItem] = [
        LLBItem(label: "电池健康度", unit: "%", kind: 0),
        LLBItem(label: "电池剩余度数", unit: "度", kind: 1),
        LLBItem(label: "功率 · 电流", unit: "", kind: 2),
        LLBItem(label: "电池温度", unit: "℃", kind: 3),
        LLBItem(label: "电机温度", unit: "℃", kind: 4),
        LLBItem(label: "控制器温度", unit: "℃", kind: 5),
        LLBItem(label: "小电瓶电压", unit: "V", kind: 6),
        LLBItem(label: "当前电压", unit: "V", kind: 7),
        LLBItem(label: "当前电流", unit: "A", kind: 8)
    ]
}

/// 9 项里的一格：小标签 + 大数值 + 小单位。
struct LLBStatCell: View {
    let item: LLBItem
    let st: LLBStatus

    /// 2.31：kind=2 格点击在「功率 ⇄ 电流」间切换。false=功率，true=电流。
    @State private var showCurrent = false

    /// decimals：<0 原样（93 / 6.8），0 取整（温度），1 保留一位（电压 / 电流）
    static func num(_ s: String, decimals: Int) -> String {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return "—" }
        guard let v = Double(t) else { return t }
        if decimals < 0 { return t }
        if decimals == 0 { return String(format: "%.0f", v) }
        return String(format: "%.1f", v)
    }

    /// 1.95：取绝对值显示（电流 / 带方向符号的读数）。空串 / 非数字仍返回「—」或原样。
    static func mag(_ s: String, decimals: Int) -> String {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return "—" }
        guard let v = Double(t) else { return t }
        return String(format: "%.\(max(decimals, 0))f", abs(v))
    }

    private var valueText: String {
        switch item.kind {
        case 0: return LLBStatCell.num(st.batteryHealth, decimals: -1)
        case 1: return LLBStatCell.num(st.remainingEnergy, decimals: -1)
        case 2: return st.plugText
        case 3: return LLBStatCell.num(st.batteryTemp, decimals: 0)
        case 4: return LLBStatCell.num(st.motorTemp, decimals: 0)
        case 5: return LLBStatCell.num(st.invTemp, decimals: 0)
        case 6: return LLBStatCell.num(st.lowBatVol, decimals: 1)
        case 7: return LLBStatCell.num(st.voltage, decimals: 1)
        // 1.95：接口电流带方向符号（负=充入/回充，正=放电输出），格子里只显示大小，避免「-74.6 A」误解
        case 8: return LLBStatCell.mag(st.current, decimals: 1)
        default: return "—"
        }
    }

    private var unitText: String {
        if item.kind == 2 { return "" }
        return valueText == "—" ? "" : item.unit
    }

    /// 2.31：kind=2 格子改显示「充电功率 + 充电电流」叠两行。
    /// 功率 = 电压×|电流|÷1000（只在充电时估算），电流取绝对值。
    private var powerVal: String {
        guard st.isCharging,
              let v = Double(st.voltage.trimmingCharacters(in: .whitespacesAndNewlines)),
              let a = Double(st.current.trimmingCharacters(in: .whitespacesAndNewlines)),
              v > 0, a != 0 else { return "—" }
        return String(format: "%.1f", v * abs(a) / 1000.0)
    }

    private var currentVal: String {
        guard st.isCharging else { return "—" }
        let t = st.current.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return "—" }
        guard Double(t) != nil else { return t }
        return LLBStatCell.mag(t, decimals: 1)
    }

    var body: some View {
        if item.kind == 2 {
            // 2.31：充电格点击在「功率 ⇄ 电流」间切换；未充电只显示居中「—」。
            // 外层 VehicleInfoCard 整卡有 onTapGesture 跳详情页，这里用
            // highPriorityGesture 抢在跳转之前吞掉点击，点格子只切换、不跳页。
            VStack(spacing: 3) {
                Text(item.label)
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                    .frame(maxWidth: .infinity, alignment: .center)
                if st.isCharging {
                    HStack(spacing: 0) {
                        Text(showCurrent ? "电流 " : "功率 ")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundColor(UI.dim)
                        Text(showCurrent ? currentVal : powerVal)
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundColor(UI.text)
                        Text(showCurrent ? " A" : " kW")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundColor(UI.dim)
                    }
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                    .frame(maxWidth: .infinity, alignment: .center)
                } else {
                    // 未充电：显示「KW · A」占位，居中。
                    Text("KW · A")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundColor(UI.text)
                        .frame(maxWidth: .infinity, alignment: .center)
                }
            }
            .frame(maxWidth: .infinity, alignment: .center)
            .contentShape(Rectangle())
            .highPriorityGesture(TapGesture().onEnded {
                if st.isCharging { showCurrent.toggle() }
            })
        } else {
            VStack(spacing: 3) {
                Text(item.label)
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                HStack(alignment: .firstTextBaseline, spacing: 2) {
                    Text(valueText)
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundColor(UI.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.65)
                    if !unitText.isEmpty {
                        Text(unitText)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundColor(UI.dim)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .center)
        }
    }
}

/// 1.86：截图里另外那几项数据（52Car 车辆卡那批），单独拆成 8 格直接并进「车辆信息」卡，
/// 不再单独做概况卡。顺序：续航里程 / 电量 / 上电状态 / 车门状态 / **车锁状态** /
/// 昨日行驶里程 / 总里程 / 今日里程。
///
/// 1.93：第 5 格由「车窗状态」换成「车锁状态」——车窗 16 个字段在这台车上恒 0
///（主驾开着也报 0，实测不可用），而 `doorLockStatus` 实测随落锁/解锁实时变化。
/// 1.97：车窗字段与界面已彻底删除（不可用）；车门（第 4 格）实测开门报 1，保留。
struct LLBExtraItem {
    let label: String
    /// 0 续航 1 电量 2 上电 3 车门 4 车锁 5 昨日里程 6 总里程 7 今日里程
    let kind: Int

    static let all: [LLBExtraItem] = [
        LLBExtraItem(label: "续航里程", kind: 0),
        LLBExtraItem(label: "车锁状态", kind: 4),
        LLBExtraItem(label: "上电状态", kind: 2),
        LLBExtraItem(label: "车门状态", kind: 3),
        LLBExtraItem(label: "电量", kind: 1),
        LLBExtraItem(label: "昨日行驶里程", kind: 5),
        LLBExtraItem(label: "总里程", kind: 6),
        LLBExtraItem(label: "今日里程", kind: 7)
    ]
}

/// 8 个新数据的小格（4 列）：标签 + 数值 + 单位，样式与上面 9 项同一套，字号小一号。
///
/// 字段：续航 `leftMileage`、电量 `batterySoc`、上电 综合判定（电压 ≥100V / 电流 ≥1A / 充电标志；
/// 1.93 起不再用 `accActPos`，实测那是油门踏板开度）、车门 `doorOpenStatus`、车锁 `doorLockStatus`、
/// 昨日里程 `/car/yesterday/mileage` 的 `data.trip`、总里程 `mileage`、今日里程 `Store.shared.llbEcoKm`（总里程当日增量）。
struct LLBExtraCell: View {
    let item: LLBExtraItem
    let st: LLBStatus
    let trip: String
    /// 2.48：是否主页。主页 kind=5 格显示「瞬时功耗」（电压×电流估算），
    /// 详情页仍显示「昨日行驶里程」。默认 false（详情页）。
    var isHome: Bool = false
    /// 2.04：订阅 A 账号锁态，保证锁车 / 解锁后「车锁状态」格跟着顶部大字一起变
    @ObservedObject private var engine = AutoEngine.shared

    /// 68180 → 68,180；非数字原样；空 → —
    static func grouped(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return "—" }
        guard let n = Int(t) else { return t }
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.groupingSeparator = ","
        f.usesGroupingSeparator = true
        return f.string(from: NSNumber(value: n)) ?? t
    }

    private static func trimmed(_ s: String) -> String {
        return s.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var valueText: String {
        switch item.kind {
        case 0: return LLBStatCell.num(st.range, decimals: -1)
        case 1: return LLBStatCell.num(st.soc, decimals: -1)
        case 2:
            // 1.93：只按电压/电流判（accActPos 是油门踏板开度，不是上电档位，已移出判定）
            let hasAny = !LLBExtraCell.trimmed(st.voltage).isEmpty
                || !LLBExtraCell.trimmed(st.current).isEmpty
            if !hasAny { return "—" }
            return st.powerText
        case 3:
            // 车门 doorOpenStatus：这台车实测行驶中一直 0（全关），可用但只在非 0 时告警
            let a = LLBExtraCell.trimmed(st.doorOpen)
            if a.isEmpty { return "—" }
            return a == "0" ? "门已关" : "门未关"
        case 4:
            // 2.04：车锁状态与顶部大字统一口径 —— 优先用 A 账号（蓝牙 / 远程）的锁态，
            // 它与顶部「已锁车 / 未锁车」是同一个来源；A 拿不到（没连蓝牙、没登录）时
            // 才退回 B 账号云端的 doorLockStatus 兜底，并标「云端」。
            // 之前这里只读 B 云端，和顶部 A 锁态是两个来源、刷新节奏不同步，
            // 会出现「明明锁了车，这里还显示未锁车」的矛盾。
            let e = engine
            if e.driveRunning {
                return e.driveUnlocked ? "未锁车" : "已锁车"
            }
            if e.armedKnown {
                return e.armed ? "已锁车" : "未锁车"
            }
            let a = LLBExtraCell.trimmed(st.doorLock)
            if a.isEmpty { return "—" }
            return a == "1" ? "已锁车" : "未锁车"
        case 5:
            // 2.48：主页显示「瞬时功耗」= 电压 × |电流| ÷ 1000（kW），
            // 详情页仍显示「昨日行驶里程」。车机无原生功率字段
            // （chargePower 恒空、supportChargePower=0），只能按 V×|I| 估算。
            if isHome {
                // 2.48：主页显示「瞬时功耗」。只排除「充电中」——充电时的电流是充入
                // 动力电池的充电功率（303V×9.7A≈2.9kW），不是行驶/驱动功耗，不该挂在这格。
                // 但「上电/RAP/行驶」都算在用电，都要显示（isPowered 判据太严，RAP 时
                // 高压未吸合、电压是小电瓶 12V，会被误杀），所以这里只挡充电这一种情况。
                guard !st.isCharging,
                      let v = Double(LLBExtraCell.trimmed(st.voltage)),
                      let a = Double(LLBExtraCell.trimmed(st.current)),
                      v > 0, a != 0 else { return "—" }
                let kw = v * abs(a) / 1000.0
                if kw < 0.001 { return "—" }   // 熄火锁车时电流为 0，别显示 0
                if kw >= 0.1 {
                    return String(format: "%.1f", kw)
                } else {
                    // 小功率（<100W）用 W 显示，避免「0.0 kW」看不出数值。
                    return String(format: "%.0f", kw * 1000)
                }
            }
            let t = LLBExtraCell.trimmed(trip)
            return t.isEmpty ? "—" : LLBExtraCell.grouped(t)
        case 6:
            let t = LLBExtraCell.trimmed(st.mileage)
            return t.isEmpty ? "—" : LLBExtraCell.grouped(t)
        case 7:
            // 2.44：今日里程统一走 Store.todayMileageKm()（快照差值优先、增量兜底），
            // 和能耗面板 / 历史轨迹页口径一致。
            let km = Store.shared.todayMileageKm()
            if km <= 0 { return "—" }
            return String(format: "%.1f", km)
        default:
            return "—"
        }
    }

    private var unitText: String {
        let v = valueText
        if v == "—" { return "" }
        switch item.kind {
        case 0, 6, 7: return "km"
        case 1: return "%"
        case 5:
            // 2.48：主页瞬时功耗 ≥0.1kW 显示 kW，否则（<100W）显示 W；
            // 详情页仍是昨日里程，单位 km。
            if isHome {
                guard let kw = Double(v) else { return "kW" }
                return kw >= 0.1 ? "kW" : "W"
            }
            return "km"
        default: return ""
        }
    }

    /// 状态类给颜色：关好 / 已上电绿，没关橙；未上电灰
    private var valueColor: Color {
        let v = valueText
        switch item.kind {
        case 2:
            if v == "已上电" { return UI.ok }
            if v == "充电中" { return UI.ok }
            if v == "未上电" { return UI.dim }
            return UI.text
        case 3:
            if v == "门已关" { return UI.ok }
            if v == "门未关" { return UI.warn }
            return UI.text
        case 4:
            if v == "已锁车" { return UI.ok }
            if v == "未锁车" { return UI.warn }
            return UI.text
        default:
            return UI.text
        }
    }

    /// 2.48：主页 kind=5 格标签显示「瞬时功耗」，其它用 item.label 原样。
    private var displayLabel: String {
        if isHome && item.kind == 5 { return "瞬时功耗" }
        return item.label
    }

    var body: some View {
        VStack(spacing: 3) {
            Text(displayLabel)
                .font(.system(size: 10.5))
                .foregroundColor(UI.dim)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                Text(valueText)
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundColor(valueColor)
                    .lineLimit(1)
                    .minimumScaleFactor(0.6)
                if !unitText.isEmpty {
                    Text(unitText)
                        .font(.system(size: 10, weight: .medium))
                        .foregroundColor(UI.dim)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .center)
    }
}

/// 1.87：九项网格（3 列 × 3 行），用固定 HStack 排，不再用 LazyVGrid。
///
/// 原来卡片外层是 Button、里面塞 LazyVGrid + 条件内容，数据一变容器重算，
/// 懒加载网格会慢一拍复用旧格子——视频里「车辆信息」标题和 68,180 叠在一起、
/// 数字闪跳就是这么来的。固定行列表没有复用，宽度平分也更稳。
struct LLBGrid9: View {
    let st: LLBStatus
    var spacing: CGFloat = 14
    var colSpacing: CGFloat = 10

    /// 2.56：把 LLBItem.all 按每行 3 格分块（2.59 删掉额定容量后共 9 项，正好 3 行 × 3 列）。
    private var rows: [[LLBItem]] {
        let items = LLBItem.all
        var out: [[LLBItem]] = []
        var idx = 0
        while idx < items.count {
            let end = min(idx + 3, items.count)
            out.append(Array(items[idx..<end]))
            idx = end
        }
        return out
    }

    var body: some View {
        VStack(alignment: .leading, spacing: spacing) {
            ForEach(rows.indices, id: \.self) { r in
                GeometryReader { geo in
                    let w = (geo.size.width - colSpacing * 2) / 3
                    HStack(alignment: .top, spacing: colSpacing) {
                        ForEach(rows[r].indices, id: \.self) { c in
                            LLBStatCell(item: rows[r][c], st: st)
                                .frame(width: w, alignment: .leading)
                        }
                    }
                }
                .frame(height: 40)
            }
        }
    }
}

/// 1.87：另外 8 格（4 列 × 2 行）的固定网格，同上不用 LazyVGrid。
struct LLBGrid8: View {
    let st: LLBStatus
    let trip: String
    /// 2.48：是否主页（主页 kind=5 显示瞬时功耗，详情页显示昨日里程）。
    var isHome: Bool = false
    var spacing: CGFloat = 14
    var colSpacing: CGFloat = 10

    var body: some View {
        VStack(alignment: .leading, spacing: spacing) {
            ForEach(0..<2, id: \.self) { r in
                GeometryReader { geo in
                    let w = (geo.size.width - colSpacing * 3) / 4
                    HStack(alignment: .top, spacing: colSpacing) {
                        ForEach(0..<4, id: \.self) { c in
                            LLBExtraCell(item: LLBExtraItem.all[r * 4 + c], st: st, trip: trip, isHome: isHome)
                                .frame(width: w, alignment: .leading)
                        }
                    }
                }
                .frame(height: 40)
            }
        }
    }
}

/// 主页上的「车辆信息」卡（1.84）：3×3 九项 + 1.86 追加 8 格 + 底部一行预约充电状态，
/// 整块可点进详情页；右上角「采集 HH:mm ↻ ›」里的 ↻ 是 1.87 新增的手动刷新按钮。
///
/// 1.87 起外层不再用 Button 包住整张卡，改成 contentShape + onTapGesture：
/// Button 里套 Button（刷新按钮）在 iOS 14 只会响应外层，而且 Button 的 label
/// 里带条件内容时刷新容易出现文字重叠的残影。
struct VehicleInfoCard: View {
    @ObservedObject var llb = LLBStore.shared
    var onOpen: () -> Void = {}

    init(onOpen: @escaping () -> Void = {}) {
        self.onOpen = onOpen
    }

    static func shortTime(_ s: String) -> String {
        let parts = s.split(separator: " ")
        if parts.count >= 2 {
            let t = String(parts[1])
            return t.count >= 5 ? String(t.prefix(5)) : t
        }
        return s
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 6) {
                Text("车辆信息")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(UI.text)
                    .lineLimit(1)
                // 2.32：标题右侧「更新 18:09」已移到主页指标栏第二格刷新格，这里删掉。
                Spacer(minLength: 4)
                Image(systemName: "chevron.right")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(UI.dim.opacity(0.55))
            }

            if llb.configured, let st = llb.status {
                LLBGrid9(st: st, spacing: 10, colSpacing: 8)
                Rectangle().fill(UI.line).frame(height: 1)
                LLBGrid8(st: st, trip: llb.yesterdayTrip, isHome: true, spacing: 10, colSpacing: 8)
            } else if llb.configured {
                Text(llb.loading ? "正在读取车辆信息…" : (llb.note.isEmpty ? "点一下读取车辆信息与预约充电" : llb.note))
                    .font(.system(size: 12))
                    .foregroundColor(llb.note.hasPrefix("✗") ? UI.warn : UI.dim)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("点这里登录菱菱邦账号，显示车辆信息与预约充电")
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .onTapGesture {
            Haptic.tap()
            onOpen()
        }
        .onAppear {
            llb.refreshIfStale()
        }
    }
}

/// 车辆信息与充电的完整页面（主页弹层 / 设置入口共用）。
struct VehicleInfoPage: View {
    @ObservedObject var llb = LLBStore.shared
    @State private var showReserve = false
    @State private var showCancel = false
    /// 1.87：本页手动打开的充电详情（弹层里再弹，不能挂主页那个）
    @State private var showCharge = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                if llb.configured {
                    statusCard
                    chargeCard
                    noteLine
                    profileCard
                }
                // 2.02：菱菱邦账号槽从这里管（登录卡 + 槽位卡同在一页），
                // 不再放在「账号与版本」里和五菱控车 A 账号混在一起。
                LLBAccountCard()
                LLBSlotManagerCard()
            }
            .padding(16)
            .padding(.bottom, 12)
            .actionSheet(isPresented: $showCancel) {
                ActionSheet(title: Text("取消预约充电？"),
                            message: Text("取消后车辆不再按预约时段充电。"),
                            buttons: [
                                .destructive(Text("取消预约")) {
                                    Haptic.tap()
                                    llb.cancelReserve { _ in }
                                },
                                .cancel(Text("返回"))
                            ])
            }
            .fullScreenCover(isPresented: $showCharge) {
                ChargeDetailSheet().appTheme()
            }
        }
        .background(UI.bg.ignoresSafeArea())
        .onAppear {
            // 1.87：如果主页那边已经挂起「充电详情」请求（比如刚插枪），在本页接住；
            // 否则主页与弹层同时抢一个 sheet，iOS 14 只会弹一个。
            if llb.showChargeSheet {
                llb.showChargeSheet = false
                showCharge = true
            }
            // 2.03：本页是唯一需要 10 秒轮询的地方；离开时 onDisappear 切回 60 秒档
            llb.setDetailVisible(true)
            llb.refreshIfStale()
        }
        .onDisappear {
            llb.setDetailVisible(false)
        }
        .onChange(of: llb.showChargeSheet) { on in
            if on {
                llb.showChargeSheet = false
                showCharge = true
            }
        }
    }

    // 2.01：小组件已删除，「小组件共享区诊断」那一行（容器 / 文件 / 偏好三个通道
    // 各自通不通）也随之拿掉 —— 没有第二个进程要读这份数据，诊断它没有意义。

    // MARK: 车辆信息 9 项

    private var statusCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    SectionTitle(text: "车辆信息")
                    if llb.loading {
                        ProgressView()
                            .progressViewStyle(CircularProgressViewStyle(tint: UI.dim))
                            .scaleEffect(0.55)
                            .frame(width: 12, height: 12)
                    }
                    Spacer(minLength: 4)
                    Button(action: {
                        Haptic.tap()
                        llb.refresh()
                    }) {
                        Text(llb.loading ? "读取中…" : "刷新")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(llb.loading ? UI.dim : UI.accent)
                    }
                    .disabled(llb.loading)
                }

                if let st = llb.status {
                    LLBGrid9(st: st, spacing: 16, colSpacing: 12)
                    Rectangle().fill(UI.line).frame(height: 1)
                    LLBGrid8(st: st, trip: llb.yesterdayTrip, spacing: 14, colSpacing: 10)
                    Text(subline(st))
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                        .fixedSize(horizontal: false, vertical: true)
                    // 1.93：今日能耗 / 自动重登状态（有才显示）
                    if !llb.ecoText.isEmpty {
                        Text(llb.ecoText)
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if !llb.reloginNote.isEmpty {
                        Text("· " + llb.reloginNote)
                            .font(.system(size: 10.5))
                            .foregroundColor(llb.reloginNote.contains("失败") ? UI.warn : UI.dim)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                } else {
                    Text(llb.loading ? "正在读取车辆信息…" : (llb.note.isEmpty ? "点右上角「刷新」读取车辆信息" : llb.note))
                        .font(.system(size: 12))
                        .foregroundColor(llb.note.hasPrefix("✗") ? UI.warn : UI.dim)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    /// 车名 / 车况 / 采集时间，一行小字（电量 / 续航 / 里程等都在网格里，这里不重复）
    ///
    /// 1.89：不再显示接口的 `statusName`（这台车熄火时它也返回「补电中」，会误报正在补电）。
    /// 1.93：改成 A（蓝牙/远程）+ B（电压电流）双源统一判定；顺带附上 GPS 估算车速。
    private func subline(_ st: LLBStatus) -> String {
        var parts: [String] = []
        if !st.carName.isEmpty { parts.append(st.carName) }
        let blePowered = AutoEngine.shared.driveRunning
        if st.isCharging || !st.voltage.isEmpty || !st.current.isEmpty {
            parts.append(st.unifiedPowerText(blePowered: blePowered))
        }
        if llb.estSpeedKph > 0 { parts.append("车速约 \(llb.estSpeedKph) km/h") }
        if !st.collectTime.isEmpty { parts.append("更新 \(st.collectTime)") }
        return parts.joined(separator: " · ")
    }

    // MARK: 1.93 车辆档案

    private var profileRows: [(String, String)] {
        guard let st = llb.status else { return [] }
        var rows: [(String, String)] = []
        var modelParts: [String] = []
        if !st.carType.isEmpty { modelParts.append(st.carType) }
        if !st.carModel.isEmpty { modelParts.append(st.carModel) }
        if !modelParts.isEmpty { rows.append(("车型", modelParts.joined(separator: " · "))) }
        if !st.carYear.isEmpty { rows.append(("年款", st.carYear)) }
        if !st.colorName.isEmpty { rows.append(("颜色", st.colorName)) }
        if !st.vsn.isEmpty { rows.append(("车机版本", st.vsn)) }
        if !st.vin.isEmpty { rows.append(("车架号", st.vin)) }
        return rows
    }

    private var profileCard: some View {
        let rows = profileRows
        return Group {
            if !rows.isEmpty {
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        SectionTitle(text: "车辆档案")
                        VStack(spacing: 0) {
                            ForEach(0..<rows.count, id: \.self) { i in
                                if i > 0 {
                                    Rectangle().fill(UI.line).frame(height: 1)
                                }
                                HStack(spacing: 8) {
                                    Text(rows[i].0)
                                        .font(.system(size: 13))
                                        .foregroundColor(UI.dim)
                                    Spacer(minLength: 8)
                                    Text(rows[i].1)
                                        .font(.system(size: 13, weight: .medium))
                                        .foregroundColor(UI.text)
                                        .lineLimit(1)
                                        .minimumScaleFactor(0.75)
                                }
                                .padding(.vertical, 9)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: 充电

    private var chargeLine: String {
        guard let st = llb.status else { return "车辆状态读取中…" }
        if st.isCharging { return "充电中 · 正在给动力电池充电" }
        if st.plugState == 1 { return "已插枪 · 未充电" }
        return "未插枪 · 未充电"
    }

    private var chargeDot: Color {
        guard let st = llb.status else { return UI.dim.opacity(0.5) }
        if st.isCharging { return UI.ok }
        if st.plugState == 1 { return UI.accent }
        return UI.dim.opacity(0.65)
    }

    private var reserveActive: Bool {
        return llb.reserve?.hasReservation ?? false
    }

    private var reserveText: String {
        if let r = llb.reserve {
            return r.hasReservation ? "每天 \(r.startText) – \(r.endText)" : "未设置"
        }
        return llb.loading ? "读取中…" : "未设置"
    }

    private var chargeCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    SectionTitle(text: "充电")
                    Spacer(minLength: 4)
                    Button(action: {
                        Haptic.tap()
                        llb.showChargeSheet = true
                    }) {
                        HStack(spacing: 3) {
                            Text("充电详情")
                                .font(.system(size: 12, weight: .medium))
                            Image(systemName: "chevron.right")
                                .font(.system(size: 9, weight: .semibold))
                        }
                        .foregroundColor(UI.accent)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(PlainButtonStyle())
                }

                HStack(spacing: 8) {
                    Circle().fill(chargeDot).frame(width: 7, height: 7)
                    Text(chargeLine)
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(UI.text)
                    Spacer(minLength: 4)
                }

                Rectangle().fill(UI.line).frame(height: 1)

                Text("预约充电（每日循环）")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(UI.text)

                HStack(spacing: 10) {
                    Text(reserveText)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(reserveActive ? UI.accent : UI.dim)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    Spacer(minLength: 4)
                    PillButton(title: "修改",
                               icon: "clock",
                               color: UI.accent,
                               enabled: llb.configured && !llb.reserveBusy) {
                        showReserve = true
                    }
                    .frame(width: 84)
                    if reserveActive {
                        PillButton(title: "取消",
                                   icon: "xmark",
                                   color: UI.bad,
                                   enabled: !llb.reserveBusy) {
                            showCancel = true
                        }
                        .frame(width: 84)
                    }
                }

                Text("每天在预约时段内充电；设置前请确认车辆已连接充电枪。")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .sheet(isPresented: $showReserve) {
            ReserveChargeSheet().appTheme()
        }
    }

    @ViewBuilder
    private var noteLine: some View {
        if !llb.note.isEmpty {
            Text(llb.note)
                .font(.system(size: 12))
                .foregroundColor(llb.note.hasPrefix("✓") ? UI.ok : UI.warn)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 4)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// 菱菱邦账号卡（1.87 改成原版截图样式）：
/// 「登录方式 / 使用手机号和密码自动获取 API Token」+ 分段「API Token ｜ 账号密码」。
///
/// - 账号密码：手机号 + 密码（SecureField）→ `LLBStore.login` 调登录接口自动拿 Token，
///   成功后 Token 照旧存本机，密码只存系统 Keychain；
/// - API Token：保留原来的手动粘贴方式，两个入口二选一；
/// - 已连接时只显示状态与「断开」。
struct LLBAccountCard: View {
    @ObservedObject var llb = LLBStore.shared
    @State private var mode = 1              // 0 API Token / 1 账号密码
    @State private var draft = ""            // API Token 草稿
    @State private var mobile = ""
    @State private var password = ""
    @State private var preloaded = false

    private var draftTrimmed: String {
        return draft.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var mobileTrimmed: String {
        return mobile.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canLogin: Bool {
        return !mobileTrimmed.isEmpty && !password.isEmpty && !llb.loggingIn
    }

    /// 139****1234：只露前 3 后 4
    private static func masked(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.count >= 7 {
            let head = t.prefix(3)
            let tail = t.suffix(4)
            return "\(head)****\(tail)"
        }
        return t
    }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("登录方式")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(UI.text)
                    Text("使用手机号和密码自动获取 API Token")
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if llb.configured {
                    connectedBlock
                } else {
                    Picker("", selection: $mode) {
                        Text("API Token").tag(0)
                        Text("账号密码").tag(1)
                    }
                    .pickerStyle(SegmentedPickerStyle())

                    if mode == 0 {
                        tokenBlock
                    } else {
                        passwordBlock
                    }
                }
            }
        }
        .onAppear {
            // 回填上次登录的手机号与 Keychain 里的密码（只回填一次，避免覆盖正在输入的内容）
            if !preloaded {
                preloaded = true
                if mobile.isEmpty { mobile = Store.shared.llbMobile }
                if password.isEmpty { password = Keychain.get(Keychain.passwordKey) }
            }
        }
    }

    // MARK: 已连接

    private var connectedBlock: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Circle().fill(UI.ok).frame(width: 6, height: 6)
                Text("已连接 · Token 只存在本机")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(UI.text)
                Spacer(minLength: 4)
                Button("断开") {
                    Haptic.tap()
                    llb.logout()
                    draft = ""
                    mobile = ""
                    password = ""
                }
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(UI.bad)
            }
            if !Store.shared.llbMobile.isEmpty {
                Text("账号 " + LLBAccountCard.masked(Store.shared.llbMobile))
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
            }
            Text("第二账号只用来读车辆信息、预约充电和充电详情；A 账号、蓝牙、自动开关锁都不受影响，退出 A 账号也不会清掉它。")
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
                .fixedSize(horizontal: false, vertical: true)
            // 2.02：多账号槽位就在本页下面
            Text("要换车看车况？在下方「菱菱邦账号切换」保存账号一 / 账号二，之后点一下就切；「断开」只断当前登录，已保存的账号槽不会删。")
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: 账号密码登录

    private var passwordBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            fieldBox {
                TextField("手机号", text: $mobile)
                    .keyboardType(.numberPad)
                    .textContentType(.telephoneNumber)
                    .font(.system(size: 14))
                    .foregroundColor(UI.text)
                    .accentColor(UI.accent)
            }

            fieldBox {
                SecureField("密码", text: $password)
                    .textContentType(.password)
                    .font(.system(size: 14))
                    .foregroundColor(UI.text)
                    .accentColor(UI.accent)
            }

            VStack(alignment: .leading, spacing: 6) {
                tipRow("1", "使用五菱账号的手机号和密码登录")
                tipRow("2", "登录成功后会自动获取并保存 API Token")
                tipRow("3", "密码将存入系统 Keychain")
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(UI.cardHi)
            )

            if !llb.loginError.isEmpty {
                Text("✗ " + llb.loginError)
                    .font(.system(size: 12))
                    .foregroundColor(UI.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }

            PillButton(title: llb.loggingIn ? "登录中…" : "登录并获取 Token",
                       icon: "arrow.right.circle",
                       color: UI.accent,
                       enabled: canLogin) {
                let m = mobileTrimmed
                let p = password
                llb.login(mobile: m, password: p) { ok in
                    if ok {
                        password = ""
                        draft = ""
                    }
                }
            }
        }
    }

    private func fieldBox<V: View>(@ViewBuilder _ content: () -> V) -> some View {
        content()
            .padding(.horizontal, 10)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(UI.cardHi)
            )
    }

    private func tipRow(_ n: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(n + ".")
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(UI.dim)
                .frame(width: 12, alignment: .leading)
            Text(text)
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: 手动粘贴 API Token

    private var tokenBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("在 52Car 里登录菱菱邦账号后，把 Access Token 贴到这里，就能读车辆信息与预约充电。与 A 账号互不影响。")
                .font(.system(size: 12))
                .foregroundColor(UI.dim)
                .fixedSize(horizontal: false, vertical: true)

            fieldBox {
                TextField("粘贴 Access Token", text: $draft)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(UI.text)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                    .accentColor(UI.accent)
            }

            PillButton(title: "保存并读取",
                       icon: "checkmark.circle",
                       color: UI.accent,
                       enabled: !draftTrimmed.isEmpty) {
                let t = draftTrimmed
                llb.setToken(t)
                draft = ""
                llb.refresh()
            }
        }
    }
}

/// 主页 / 设置里点开的「车辆信息与充电」整页弹层。
struct VehicleInfoSheet: View {
    @Environment(\.presentationMode) private var pm

    var body: some View {
        NavigationView {
            VehicleInfoPage()
                .navigationTitle("车辆信息与充电")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .navigationBarTrailing) {
                        Button("完成") { pm.wrappedValue.dismiss() }
                            .font(.system(size: 15))
                            .foregroundColor(UI.accent)
                    }
                }
        }
        .navigationViewStyle(.stack)
        .accentColor(UI.accent)
        .appTheme()
    }
}

/// 设置 → 车辆信息与充电（NavigationLink 推入）。
struct VehicleInfoSettingsView: View {
    var body: some View {
        VehicleInfoPage()
            .navigationTitle("车辆信息与充电")
            .navigationBarTitleDisplayMode(.inline)
    }
}

/// 预约充电设置弹层：开始 / 结束时间（时:分）+ 保存 / 取消预约。
struct ReserveChargeSheet: View {
    @ObservedObject var llb = LLBStore.shared
    @Environment(\.presentationMode) private var pm
    @State private var startDate: Date = ReserveChargeSheet.makeDate(0, 0)
    @State private var endDate: Date = ReserveChargeSheet.makeDate(6, 0)
    @State private var ready = false

    static func makeDate(_ h: Int, _ m: Int) -> Date {
        let cal = Calendar.current
        let now = Date()
        var c = DateComponents()
        c.year = cal.component(.year, from: now)
        c.month = cal.component(.month, from: now)
        c.day = cal.component(.day, from: now)
        c.hour = h
        c.minute = m
        c.second = 0
        return cal.date(from: c) ?? now
    }

    private func hm(_ d: Date) -> (Int, Int) {
        let cal = Calendar.current
        return (cal.component(.hour, from: d), cal.component(.minute, from: d))
    }

    private var startHM: (Int, Int) { return hm(startDate) }
    private var endHM: (Int, Int) { return hm(endDate) }
    private var startMin: Int { return startHM.0 * 60 + startHM.1 }
    private var endMin: Int { return endHM.0 * 60 + endHM.1 }
    private var valid: Bool { return endMin > startMin }

    private var startTitle: String {
        return String(format: "%02d:%02d", startHM.0, startHM.1)
    }
    private var endTitle: String {
        return String(format: "%02d:%02d", endHM.0, endHM.1)
    }

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 16) {
                    Card {
                        VStack(alignment: .leading, spacing: 14) {
                            SectionTitle(text: "每日循环预约时段")

                            HStack(spacing: 8) {
                                Text("开始充电")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundColor(UI.text)
                                Text(startTitle)
                                    .font(.system(size: 13, design: .monospaced))
                                    .foregroundColor(UI.dim)
                                Spacer(minLength: 4)
                                DatePicker("", selection: $startDate, displayedComponents: .hourAndMinute)
                                    .labelsHidden()
                                    .environment(\.locale, Locale(identifier: "zh_CN"))
                            }

                            Divider().background(UI.line)

                            HStack(spacing: 8) {
                                Text("结束充电")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundColor(UI.text)
                                Text(endTitle)
                                    .font(.system(size: 13, design: .monospaced))
                                    .foregroundColor(UI.dim)
                                Spacer(minLength: 4)
                                DatePicker("", selection: $endDate, displayedComponents: .hourAndMinute)
                                    .labelsHidden()
                                    .environment(\.locale, Locale(identifier: "zh_CN"))
                            }

                            if !valid {
                                Text("结束时间需晚于开始时间")
                                    .font(.system(size: 12))
                                    .foregroundColor(UI.warn)
                            }

                            Text("每天到开始时间自动开始充电、到结束时间停止。开始充电前请确认车辆已连接充电枪。")
                                .font(.system(size: 11))
                                .foregroundColor(UI.dim)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    HStack(spacing: 10) {
                        PillButton(title: "取消", icon: "xmark", color: UI.dim) {
                            pm.wrappedValue.dismiss()
                        }
                        PillButton(title: llb.reserveBusy ? "保存中…" : "保存预约",
                                   icon: "checkmark",
                                   color: UI.accent,
                                   enabled: valid && !llb.reserveBusy) {
                            Haptic.tap()
                            let sh = startHM.0
                            let sm = startHM.1
                            let eh = endHM.0
                            let em = endHM.1
                            llb.saveReserve(startHour: sh, startMinute: sm,
                                            endHour: eh, endMinute: em) { ok in
                                if ok { pm.wrappedValue.dismiss() }
                            }
                        }
                    }

                    if !llb.note.isEmpty {
                        Text(llb.note)
                            .font(.system(size: 12))
                            .foregroundColor(llb.note.hasPrefix("✓") ? UI.ok : UI.warn)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 4)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    if llb.reserve?.hasReservation ?? false {
                        PillButton(title: llb.reserveBusy ? "处理中…" : "取消现有预约",
                                   icon: "trash",
                                   color: UI.bad,
                                   enabled: !llb.reserveBusy) {
                            Haptic.tap()
                            llb.cancelReserve { ok in
                                if ok { pm.wrappedValue.dismiss() }
                            }
                        }
                    }
                }
                .padding(16)
                .padding(.bottom, 12)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("预约充电")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("关闭") { pm.wrappedValue.dismiss() }
                        .font(.system(size: 15))
                        .foregroundColor(UI.accent)
                }
            }
        }
        .navigationViewStyle(.stack)
        .accentColor(UI.accent)
        .appTheme()
        .onAppear {
            if !ready {
                ready = true
                if let r = llb.reserve, r.hasReservation,
                   let sh = Int(r.startHour), let sm = Int(r.startMinute),
                   let eh = Int(r.endHour), let em = Int(r.endMinute) {
                    startDate = ReserveChargeSheet.makeDate(sh, sm)
                    endDate = ReserveChargeSheet.makeDate(eh, em)
                }
            }
        }
    }
}

/// 1.87：充电详情弹层（对齐 52Car 原版充电时自动弹出的那张卡）。
///
/// 什么时候弹：`LLBStore.refresh()` 读到「没充 → 充电中」时把 `showChargeSheet`
/// 置 true，主页自动弹出；已在充电时刷新不会重复弹（可随时从「充电 → 充电详情」再打开）。
///
/// 字段映射（全部来自 `LLBStatus`，没有的按原版显示 `-`）：
/// - 当前电量环形进度 = `batterySoc`（截到 0~100）
/// - 充电中状态 = `charging == "1" || vecChrgingSts == "1"`
/// - 充电类型：接口没给专门字段，按功率粗分（>450V 或 |电流|≥30A 算快充，否则慢充）
/// - 电流 `current` A：接口带方向符号（负=流入电池，正=流出）。1.94 计算功率取绝对值；
///   1.95 显示改为「大小 +（充入）/（输出）」，不再直接显示「-83.4 A」
///   实测：充电中 -83.4A / -101.2A，行驶加速 +62.8A，松电门回收 -15.4A
/// - 充电功率 = 电压×|电流|÷1000 kW（1.94：接口 `chargePower` 恒空、`supportChargePower=0`，
///   只能按 V×|I| 估算；旧版 `a > 0` 把负电流挡掉所以一直显示「—」）
/// - 剩余时间 = `leftChargeTime` 分钟（1.94：车机上报，实测 61→60 每分钟 -1；满电显示「已充满」）
/// - 电池信息：电池健康度 `batSOH`、插枪状态、电池剩余度数 `leftBatteryPower`、
///   电池温度 `batAvgTemp`、小电瓶电压 `lowBatVol`、昨日行驶里程 `yesterdayTrip`
struct ChargeDetailSheet: View {
    @ObservedObject var llb = LLBStore.shared
    @Environment(\.presentationMode) private var pm

    private var st: LLBStatus { return llb.status ?? LLBStatus() }
    private var isCharging: Bool { return st.isCharging }

    private var socValue: Double {
        let t = st.soc.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let v = Double(t) else { return 0 }
        return min(max(v, 0), 100)
    }

    private var socText: String {
        let t = st.soc.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return "--" }
        if socValue == socValue.rounded() { return String(format: "%.0f", socValue) }
        return String(format: "%.1f", socValue)
    }

    private var statusText: String {
        if isCharging { return "充电中" }
        if st.plugState == 1 { return "已插枪" }
        return "未插枪"
    }

    private var voltageText: String {
        let v = LLBStatCell.num(st.voltage, decimals: 1)
        return v == "—" ? "—" : v + " V"
    }

    private var chargeKind: String {
        guard isCharging else { return "—" }
        let v = Double(st.voltage.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let a = Double(st.current.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        // 1.94：同样取绝对值（旧代码负电流永远过不了 ≥30A，快充会被错标成慢充）
        if v > 450 || abs(a) >= 30 { return "快充" }
        return "慢充"
    }

    /// 剩余时间：`leftChargeTime` 车机上报的剩余分钟数（1.94 起，实测每分钟 -1）。
    /// 1.98 紧凑写法：`26 分钟` / `1 小时 5 分`，让三列并排时不换行。
    private var remainText: String {
        guard isCharging else { return "—" }
        if socValue >= 100 { return "已充满" }
        let t = st.leftChargeTime.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let m = Int(t), m > 0 else { return "—" }
        if m >= 60 {
            let h = m / 60, r = m % 60
            return r == 0 ? "\(h) 小时" : "\(h) 小时 \(r) 分"
        }
        return "\(m) 分钟"
    }

    /// 1.98：主视觉只放功率数字（= 电压×|电流|÷1000 估算）；未充电不推算。
    private var powerNumber: String {
        guard isCharging else { return "—" }
        guard let v = Double(st.voltage.trimmingCharacters(in: .whitespacesAndNewlines)),
              let a = Double(st.current.trimmingCharacters(in: .whitespacesAndNewlines)),
              v > 0, a != 0 else { return "—" }
        return String(format: "%.1f", v * abs(a) / 1000.0)
    }

    /// 电流方向词：负 = 流入电池（充入），正 = 流出（输出，放电）；1.95 起不显示负号。
    private var currentDir: String {
        guard let a = Double(st.current.trimmingCharacters(in: .whitespacesAndNewlines)) else { return "" }
        if a < 0 { return "充入" }
        if a > 0 { return "输出" }
        return ""
    }

    /// 三列里的电流：只显示大小 + A，方向放在标签上（「电流 · 充入」）。
    private var currentShortText: String {
        let t = st.current.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return "—" }
        guard Double(t) != nil else { return t }
        return LLBStatCell.mag(t, decimals: 1) + " A"
    }

    /// 顶部右侧：车名（充电时再叠一个快充/慢充）
    private var topMeta: String {
        let car = st.carName.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = car.isEmpty ? "车辆" : car
        return isCharging ? name + " · " + chargeKind : name
    }

    /// 2.51：正在进行的充电记录（插枪即落盘，endAt==0）。用于算已充时长/已充入电量。
    private var activeRecord: ChargeRecord? {
        return llb.chargeRecords.first { $0.isInProgress }
    }

    /// 2.51：已充时长（从插枪时刻到现在）。
    private var chargedDurationText: String {
        guard isCharging, let r = activeRecord, r.startAt > 0 else { return "—" }
        let sec = max(0, Int64(Date().timeIntervalSince1970) - r.startAt)
        if sec < 60 { return "\(sec) 秒" }
        let m = sec / 60
        if m < 60 { return "\(m) 分钟" }
        let h = m / 60, rm = m % 60
        return rm == 0 ? "\(h) 小时" : "\(h) 小时 \(rm) 分"
    }

    /// 2.51：已充入电量（本次）。优先取记录里累计的 gainedKwh（结束回填）；
    /// 进行中则用「当前剩余度数 − 开始剩余度数」实时估算。
    private var chargedKwhText: String {
        guard isCharging, let r = activeRecord, r.startKwh > 0 else { return "—" }
        let cur = Double(st.remainingEnergy.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        if cur > 0 {
            let gained = max(0, cur - r.startKwh)
            return String(format: "%.1f 度", gained)
        }
        if r.gainedKwh > 0 { return String(format: "%.1f 度", r.gainedKwh) }
        return "—"
    }

    /// 2.51：充电倒计时（与剩余时间同源 leftChargeTime，但做大字倒计时展示）。
    private var countdownText: String {
        guard isCharging else { return "—" }
        if socValue >= 100 { return "已充满" }
        let t = st.leftChargeTime.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let m = Int(t), m > 0 else { return "—" }
        if m >= 60 {
            let h = m / 60, r = m % 60
            return r == 0 ? "\(h) 小时" : "\(h) 小时 \(r) 分"
        }
        return "\(m) 分钟"
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("充电详情")
                    .font(.system(size: 17, weight: .bold))
                    .foregroundColor(UI.text)
                Spacer(minLength: 4)
                Button(action: {
                    Haptic.tap()
                    pm.wrappedValue.dismiss()
                }) {
                    Text("收起")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(UI.accent)
                        .padding(.vertical, 4)
                        .padding(.leading, 12)
                        .contentShape(Rectangle())
                }
                .buttonStyle(PlainButtonStyle())
            }
            .padding(.horizontal, 18)
            .padding(.top, 16)
            .padding(.bottom, 10)

            ScrollView {
                VStack(spacing: 12) {
                    // 2.51：充电详情重排 —— 聚焦「这一枪正在充」的动态数据，
                    // 绿色统一强调充电过程，静态字段一律不堆进来。靠顶排布。
                    // ① 状态条
                    HStack(spacing: 8) {
                        Circle()
                            .fill(isCharging ? UI.ok : UI.dim)
                            .frame(width: 9, height: 9)
                        Text(statusText)
                            .font(.system(size: 15, weight: .bold))
                            .foregroundColor(isCharging ? UI.ok : UI.dim)
                        Spacer(minLength: 8)
                        Text(topMeta)
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                            .lineLimit(1)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 12)
                    .background(isCharging ? UI.ok.opacity(0.08) : UI.cardHi)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(isCharging ? UI.ok.opacity(0.25) : UI.line, lineWidth: 1))

                    // ② 主卡：功率大字 + 电量环（绿色）
                    Card {
                        HStack(alignment: .center, spacing: 12) {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("当前充电功率")
                                    .font(.system(size: 12))
                                    .foregroundColor(UI.dim)
                                HStack(alignment: .firstTextBaseline, spacing: 4) {
                                    Text(powerNumber)
                                        .font(.system(size: 48, weight: .bold))
                                        .foregroundColor(isCharging ? UI.ok : UI.text)
                                        .lineLimit(1)
                                        .minimumScaleFactor(0.55)
                                    if isCharging {
                                        Text("kW")
                                            .font(.system(size: 17, weight: .semibold))
                                            .foregroundColor(UI.ok)
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            ring
                        }
                        .padding(.vertical, 8)
                    }

                    // ③ 已充时长 / 已充入电量
                    HStack(spacing: 12) {
                        progressCell("已充时长", chargedDurationText)
                        progressCell("已充入电量", chargedKwhText)
                    }

                    // ④ 三列：剩余时间 / 电压 / 电流
                    HStack(spacing: 12) {
                        trioCell("剩余时间", remainText, highlight: true)
                        trioCell("电压", voltageText, highlight: false)
                        trioCell(currentDir.isEmpty ? "电流" : "电流 · " + currentDir, currentShortText, highlight: false)
                    }

                    // ⑤ 充电倒计时
                    Card {
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("充电倒计时")
                                    .font(.system(size: 12))
                                    .foregroundColor(UI.dim)
                                Text("预计充满时间")
                                    .font(.system(size: 10))
                                    .foregroundColor(UI.dim)
                            }
                            Spacer()
                            Text(countdownText)
                                .font(.system(size: 26, weight: .bold))
                                .foregroundColor(UI.ok)
                                .minimumScaleFactor(0.6)
                                .lineLimit(1)
                        }
                        .padding(.vertical, 4)
                    }

                    if !llb.note.isEmpty && llb.note.hasPrefix("✗") {
                        Text(llb.note)
                            .font(.system(size: 11))
                            .foregroundColor(UI.warn)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 4)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 24)
            }
        }
        .background(UI.bg.ignoresSafeArea())
        .accentColor(UI.accent)
    }

    // MARK: 1.98 充电卡片小组件

    /// 电量小时钟（64pt）：轨道 UI.cardHi、进度 UI.ok。
    private var ring: some View {
        ZStack {
            Circle()
                .stroke(UI.cardHi, lineWidth: 6)
            Circle()
                .trim(from: 0, to: CGFloat(socValue / 100.0))
                .stroke(UI.ok, style: StrokeStyle(lineWidth: 6, lineCap: .round))
                .rotationEffect(.degrees(-90))
            VStack(spacing: 0) {
                Text(socText + (socText == "--" ? "" : "%"))
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(UI.ok)
                    .lineLimit(1)
                    .minimumScaleFactor(0.55)
                Text("电量")
                    .font(.system(size: 8))
                    .foregroundColor(UI.dim)
                    .lineLimit(1)
            }
            .padding(.horizontal, 4)
        }
        .frame(width: 64, height: 64)
    }

    /// 2.51：已充时长 / 已充入电量 两格（绿色数值）。
    private func progressCell(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label)
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
            Text(value)
                .font(.system(size: 18, weight: .bold))
                .foregroundColor(value == "—" ? UI.dim : UI.ok)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(UI.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(UI.line, lineWidth: 1))
    }

    /// 2.51：三列之一（剩余时间 / 电压 / 电流），绿色数值，剩余时间可高亮。
    private func trioCell(_ label: String, _ value: String, highlight: Bool) -> some View {
        VStack(alignment: .center, spacing: 5) {
            Text(label)
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text(value)
                .font(.system(size: 16, weight: .bold))
                .foregroundColor(value == "—" ? UI.dim : UI.ok)
                .lineLimit(1)
                .minimumScaleFactor(0.6)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 14)
        .padding(.horizontal, 8)
        .background(highlight ? UI.ok.opacity(0.08) : UI.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(highlight ? UI.ok.opacity(0.25) : UI.line, lineWidth: 1))
    }
}


// ==========================================================================
//  SXKC/UI/MapPage.swift  ——  全屏地图页（实时追踪/围栏/轨迹/导航入口）
// ==========================================================================

//
//  MapPage.swift
//  1.39：地图页五个功能按原版重做（三个整屏页在 MapPanels.swift）
//
//  —— 以下是拆包得到的原版实现，不是猜的 ——
//
//  · 实时追踪 = TrackFlowController（iOS 二进制里同样有 TrackFlowController /
//    TrackFlowControllerFactory / showTrackFlow）。做法是**定时器循环**：
//    安卓版每轮 60 秒（const-wide/32 #0xEA60），先发 303598 叫车机定位，
//    等 1.9 秒（const-wide/16 #0x76C）再发 203100 读状态；地图跟着车走，
//    同时用手机 GPS 算「我离车多远」，字段名 lloc.pcdis。
//  · 电子围栏 = GeoFenceController + GeoFenceCellItem。**是一个列表**：
//    多个围栏，各有名字 / 圆心 / 半径；半径用 slider 调（默认 500，上限 5000，
//    步长由配置 101321 下发）；圆心可以放在车上或手机上（oncar / onphone）；
//    字段 geo.geoname / geo.radius / geo.circle.lat / geo.circle.lng /
//    geo.gis_id / geo.path / geo.type；显示开关 101323。
//    1.39 按原版截图补了编辑页的两个报警开关：入围栏报警 / 出围栏报警。
//  · 历史轨迹 = HistoryListView（按天列表）+ HistoryController（回放）：
//    先列出**每一天**一条（日期、里程 miles、平均速度 avgspd、最高速度 maxspd、
//    起止时间），点某天进回放页：进度条 slider + 前进 forward / 后退 backward +
//    播放 his.start / 停止 his.stop，每个点显示速度（KM/H），还能切卫星图和路况。
//    1.40：数据来自**服务端**，不是手机本地。取证结果 ——
//      · `HistoryController.onQueryHis(JJ)` 发 `901011`，body 里
//        tid + bgdt/eddt/bgsdt/edsdt 四个**秒**数，eddt = bgdt + 86400；
//        响应 body.rows 里纬度是 `t`、经度是 `g`（`UtilsMapPath.setPath` 读的就是这两个）。
//      · 按天列表那条指令码是从服务器下发的 widget 配置里取的（键名 `dayqry`，
//        iOS 二进制里能看到 widget.map.historyListView 那一串键），包里没写死，
//        所以这一版改成「按天问 901011、按天存本地」，界面照旧按天列。
//      · 顺带修：1.39 删旧 sheet 时把地图上的轨迹线弄成了死代码（只剩 track = []），
//        现在每次刷到新位置都重读本地轨迹库。
//    1.42 真机实测（不是读代码，是真发了请求）——
//      · 每行实际是 {"u":1794585600,"t":24.82118,"g":118.5854,"s":15,"d":100,"v":"140"}：
//        u = unix **秒**、s = 速度 KM/H、d = 方向、v = 电压（14.0V）。
//        所以**时间戳和速度都有**，时长/均速/最高速都能真算 ——
//        1.40 里「服务端不给时间戳、只能显示 --」的说法是错的，已改。
//      · 一天实测 804 点（00:00–11:57），连拉 7 天都有，接口对我们账号完全可用。
//  · 导航到车 = ActionMapNavi：探测装了哪个地图——高德 com.autonavi.minimap、
//    百度 com.baidu.BaiduMap、腾讯 com.tencent.map，用 URI 直接唤起并进驾车路线；
//    一个都没装就开网页版。目的地取 lloc.lat / lloc.lng。
//  · 车辆设置 = GPS 功能设置页（原版截图就三行）：GPS 开关 / 电子围栏 /
//    隐私模式 + 查询 / 保存。有三个字段能对上：config.devcfg.privacy、
//    parseVstStatus 里读的 gps_opn / gps_cls / gps_loc。**但写入走哪条指令码
//    没有实证**（iOS 主二进制是 FairPlay 加密的，字符串读不出来），所以这一版
//    开关只记在本机，保存时会如实告诉用户，不硬发一条可能改坏车机参数的指令。
//
//  坐标：车机给 WGS-84，大陆 MapKit 要 GCJ-02，画之前统一过 MapGeo.display()。
//  原版二进制里带着同一套转换常量（6378245.0 / -0.006693421622965943），
//  说明它也是这么处理的。
//

import SwiftUI
import UIKit
import MapKit
import CoreLocation
import UserNotifications

// MARK: - 轨迹仓库

/// 本机轨迹。原版的轨迹是车机上报到服务器、App 再按天拉回来的
/// （HistoryListView 的 dayqry / tripqry，page_size 31）；我们这边拿不到
/// 那条接口的明文参数，先用本机记录顶上 —— 结构照原版：按天存、按天汇总。
final class TrackStore {

    /// 一个轨迹点。原版每个点带速度（回放时显示 KM/H）和时间（hisfmt）。
    struct Pt {
        var lat: Double
        var lng: Double
        var ts: Int64      // 毫秒
        var kph: Double
        var volt: Double   // 电压 0.1V；0 表示老数据没有。点火~14V，熄火~12.5V。
    }

    /// 一天的小结。对应原版列表里的一行：日期 / 里程 / 平均速度 / 最高速度。
    struct Day {
        var key: String        // yyyyMMdd
        var date: Date
        var count: Int
        var km: Double
        var avgKph: Double
        var maxKph: Double
        var startAt: Int64
        var endAt: Int64
        /// 行驶时长（秒）：只算真的在动的那些间隔，停车不算。
        /// 1.42 新增 —— 以前用 endAt-startAt，车停一天均速会掉到 0.5KM/H。
        var movingSec: Int64
    }

    /// 一段行程。原版列表里的「一条」就是一次从点火到熄火的完整行程：
    /// 相邻两点间隔超过 `gapSec` 就算熄火停车，切成新的一条。
    struct Trip {
        var startAt: Int64      // 毫秒
        var endAt: Int64
        var km: Double
        var movingSec: Int64
        var avgKph: Double
        var maxKph: Double
        var pts: [Pt]
    }

    static let shared = TrackStore()

    private let dir: URL
    private let dayFmt: DateFormatter

    private init() {
        let base = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        dir = base.appendingPathComponent("tracks", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir,
                                                 withIntermediateDirectories: true,
                                                 attributes: nil)
        dayFmt = DateFormatter()
        dayFmt.dateFormat = "yyyyMMdd"
        dayFmt.locale = Locale(identifier: "en_US_POSIX")
        dayFmt.timeZone = TimeZone.current
    }

    private func fileURL(_ day: String) -> URL {
        return dir.appendingPathComponent("t_" + day + ".json")
    }

    private func dayOf(_ ms: Int64) -> String {
        let sec = ms > 100_000_000_000 ? ms / 1000 : ms
        return dayFmt.string(from: Date(timeIntervalSince1970: TimeInterval(sec)))
    }

    /// 读一天的点。兼容老格式（只有 [lat,lng] 两列）。
    private func loadPts(_ url: URL) -> [Pt] {
        guard let data = try? Data(contentsOf: url),
              let any = try? JSONSerialization.jsonObject(with: data, options: []),
              let arr = any as? [[Any]] else {
            return []
        }
        var out: [Pt] = []
        for r in arr {
            guard r.count >= 2,
                  let a = r[0] as? Double, let b = r[1] as? Double else { continue }
            var t: Int64 = 0
            var v: Double = 0
            var volt: Double = 0
            if r.count >= 3, let x = r[2] as? Double { t = Int64(x) }
            if r.count >= 4, let x = r[3] as? Double { v = x }
            if r.count >= 5, let x = r[4] as? Double { volt = x }
            out.append(Pt(lat: a, lng: b, ts: t, kph: v, volt: volt))
        }
        return out
    }

    private func savePts(_ pts: [Pt], to url: URL) {
        var rows: [[Double]] = []
        rows.reserveCapacity(pts.count)
        for p in pts {
            rows.append([p.lat, p.lng, Double(p.ts), p.kph, p.volt])
        }
        if let data = try? JSONSerialization.data(withJSONObject: rows, options: []) {
            try? data.write(to: url, options: .atomic)
        }
    }

    /// 记一个点。15 米内、且不到 30 秒，直接丢掉 —— 停车时点不会无限涨。
    func append(lat: Double, lng: Double, at ms: Int64, kph: Double) {
        guard lat.isFinite, lng.isFinite, lat != 0, lng != 0 else { return }
        let t = ms > 100_000_000_000 ? ms : ms * 1000
        let url = fileURL(dayOf(t))
        var pts = loadPts(url)
        if let last = pts.last {
            let d = CLLocation(latitude: last.lat, longitude: last.lng)
                .distance(from: CLLocation(latitude: lat, longitude: lng))
            if d < 15 || t - last.ts < 30_000 { return }
        }
        pts.append(Pt(lat: lat, lng: lng, ts: t, kph: max(0, kph), volt: 0))
        savePts(pts, to: url)
    }

    /// 一天的原始点（WGS-84，未换算）。
    func points(day key: String) -> [Pt] {
        return loadPts(fileURL(key))
    }

    /// 把一天的点切成一段段行程（按条，原版那种）。
    ///
    /// 原版「一条」的边界是**点火 → 熄火**：车每次点火（发电机充电，电压 ~14V）
    /// 到下次熄火（纯电瓶，电压掉到 ~12.5V）算一趟。哪怕原地没动（0 公里）、
    /// 或者只挪了个车，也各记一条。所以这里用**电压**来切，而不是时间间隔
    /// （车熄火停车时车机也会持续上报，按时间间隔会把一整天切成错的一段段）。
    ///
    /// - `volt >= 130`（14.0V+）＝点火/行驶中
    /// - `volt <= 129`（12.5~12.7V）＝熄火
    ///
    /// 老数据（没有电压，1.40 及以前）退回「时间间隔 > gapSec」切。
    /// 返回的行程按时间正序（当天第一条在前）。
    func trips(day key: String, gapSec: Double = 1200) -> [Trip] {
        let all = loadPts(fileURL(key))
        guard all.count >= 2 else { return [] }

        // 没时间戳的老数据没法切段，整体算一条。
        let hasTs = all.contains { $0.ts > 0 }
        if !hasTs {
            var t = Trip(startAt: 0, endAt: 0, km: 0, movingSec: 0,
                         avgKph: 0, maxKph: 0, pts: all)
            Self.fillTrip(&t)
            return t.km > 0.02 ? [t] : []
        }

        // 有没有电压数据决定用哪套切分。
        let hasVolt = all.contains { $0.volt > 0 }

        var groups: [[Pt]] = []
        var cur: [Pt] = [all[0]]

        if hasVolt {
            // 2.46：切分 = 「熄火→点火」或「静止持续超阈值」二选一触发。
            // 只按电压切会把「没熄火但怠速停 1.5 小时」连成一条大行程（原版会切）。
            // 所以补一条：速度 < 5（静止）持续超过 gapSec 秒，也当作一段结束。
            var staticSince = -1.0   // 本次静止开始的时刻（毫秒）；-1 表示当前在移动
            for i in 1..<all.count {
                let prevOn = all[i - 1].volt >= 130
                let curOn = all[i].volt >= 130
                let staticNow = all[i].kph < 5

                // 静止计时：进入静止记起点，回到移动就清零。
                if staticNow {
                    if staticSince < 0 { staticSince = Double(all[i - 1].ts) }
                } else {
                    staticSince = -1
                }

                // 触发切段的两类情况：
                // (a) 熄火(<=129) → 点火(>=130)：新一趟开始；
                // (b) 静止持续超过 gapSec 秒（车停着没熄火，也要断开）。
                var split = false
                if !prevOn, curOn, !cur.isEmpty {
                    split = true
                } else if staticSince >= 0 {
                    let dur = (Double(all[i].ts) - staticSince) / 1000.0
                    if dur > gapSec { split = true }
                }

                if split {
                    groups.append(cur)
                    cur = [all[i]]
                    staticSince = -1
                } else {
                    cur.append(all[i])
                }
            }
        } else {
            // 老数据按时间间隔切
            for i in 1..<all.count {
                let dt = Double(all[i].ts - all[i - 1].ts) / 1000.0
                if dt > gapSec {
                    groups.append(cur)
                    cur = [all[i]]
                } else {
                    cur.append(all[i])
                }
            }
        }
        groups.append(cur)

        var out: [Trip] = []
        for g in groups {
            guard g.count >= 2 else { continue }
            var t = Trip(startAt: g.first!.ts, endAt: g.last!.ts, km: 0,
                         movingSec: 0, avgKph: 0, maxKph: 0, pts: g)
            Self.fillTrip(&t)
            // 原版连「原地没动 / 只挪个车」的点火都记一条（0KM），所以这里
            // 不再按里程过滤，只丢掉「连一个有效点都没有」的空段。
            out.append(t)
        }
        return out
    }

    /// 算一段行程的里程/时长/均速/最高速。和 days() 里同一套口径。
    private static func fillTrip(_ t: inout Trip) {
        guard t.pts.count >= 2 else { return }
        var km = 0.0
        var maxV = 0.0
        var sumV = 0.0
        var nV = 0
        var movingSec = 0.0
        for i in 1..<t.pts.count {
            let a = CLLocation(latitude: t.pts[i - 1].lat, longitude: t.pts[i - 1].lng)
            let b = CLLocation(latitude: t.pts[i].lat, longitude: t.pts[i].lng)
            let d = a.distance(from: b)
            let dt = Double(t.pts[i].ts - t.pts[i - 1].ts) / 1000.0
            if dt > 0, dt < 600 {
                let kph = d / dt * 3.6
                if kph >= 2 {
                    km += d
                    movingSec += dt
                }
            }
        }
        for p in t.pts {
            if p.kph > maxV { maxV = p.kph }
            if p.kph > 0 { sumV += p.kph; nV += 1 }
        }
        km = km / 1000.0
        t.km = km
        t.movingSec = Int64(movingSec)
        // 2.45：均速统一用「距离 ÷ 移动时长」一个口径，不再用 sumV/nV 兜底。
        // 否则短行程会走「平均所有点速度(含漂移)」分支，出现均速 > 最高速的荒谬结果。
        if movingSec >= 30 {
            t.avgKph = km / (movingSec / 3600.0)
        } else {
            // 移动时长太短(<30s)算不出可信均速：置 0，交给展示层显示「--」，
            // 绝不让均速超过最高速。
            t.avgKph = 0
        }
        t.maxKph = maxV
    }

    /// yyyyMMdd，和文件名一致。给「从车机补历史」用。
    static func key(_ date: Date) -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd"
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone.current
        return f.string(from: date)
    }

    /// 把服务端取回来的一天并进本地。
    ///
    /// 1.42 订正两件事：
    /// 1) 服务端**是给时间戳和速度的**（`u` 秒 / `s` KM/H），之前按「只给坐标」
    ///    处理、把 ts 记 0，导致补回来的那几天时长和均速只能显示「--」；
    /// 2) 以前「本地已有 2 个点就整天空着不动」，会让 App 顺手记的三五个点
    ///    挡住服务端几百个点。现在改成**按时间取并集**：两边都留，同一时刻
    ///    （8 秒内）只留一个，速度取大的那个。
    func merge(day key: String, pts src: [CarAPI.HistoryPoint]) {
        guard src.count >= 2 else { return }
        let url = fileURL(key)
        let local = loadPts(url)

        var all: [Pt] = []
        // 本地老数据里 ts==0 的是 1.40 补回来的「纯几何点」，服务端整天的点
        // 已经覆盖它，丢掉，否则会排到 1970 去。
        for p in local where p.ts > 0 { all.append(p) }
        for p in src {
            all.append(Pt(lat: p.lat, lng: p.lng, ts: p.ts, kph: p.kph, volt: p.volt))
        }
        all.sort { $0.ts < $1.ts }

        var out: [Pt] = []
        out.reserveCapacity(all.count)
        for p in all {
            if let last = out.last, p.ts - last.ts < 8_000 {
                // 服务端点带电压（能判断点火/熄火），本地点不带；带电压的优先保留，
                // 否则速度取大的那个。
                if last.volt <= 0, p.volt > 0 {
                    out[out.count - 1] = p
                } else if p.kph > last.kph {
                    out[out.count - 1] = p
                }
                continue
            }
            out.append(p)
        }
        guard out.count >= 2 else { return }
        savePts(out, to: url)
    }

    /// 最近几天的点，按时间正序（昨天 → 今天），已换成地图坐标。
    func points(daysBack: Int = 1,
                now: Int64 = Int64(Date().timeIntervalSince1970)) -> [CLLocationCoordinate2D] {
        var out: [CLLocationCoordinate2D] = []
        let span = max(0, daysBack)
        for i in stride(from: span, through: 0, by: -1) {
            let d = Date(timeIntervalSince1970: TimeInterval(now - Int64(i) * 86400))
            let day = dayFmt.string(from: d)
            for p in loadPts(fileURL(day)) {
                out.append(MapGeo.display(lat: p.lat, lng: p.lng))
            }
        }
        if out.count > 2000 { return Array(out.suffix(2000)) }
        return out
    }

    /// 按天汇总，日期新的在前。原版列表一次给 31 天。
    func days() -> [Day] {
        let fm = FileManager.default
        guard let list = try? fm.contentsOfDirectory(at: dir,
                                                     includingPropertiesForKeys: nil) else {
            return []
        }
        var out: [Day] = []
        for u in list {
            guard u.lastPathComponent.hasPrefix("t_"), u.pathExtension == "json" else { continue }
            let key = u.deletingPathExtension().lastPathComponent
                .replacingOccurrences(of: "t_", with: "")
            let pts = loadPts(u)
            if pts.isEmpty { continue }

            var km = 0.0
            var maxV = 0.0
            var sumV = 0.0
            var nV = 0
            // 行驶时间：只累计「确实在动」的那几段。
            // 不能用首末时间相减 —— 车停 8 小时也在这段里，均速会算成 0.5KM/H。
            var movingSec = 0.0
            // 老数据（1.40 及以前）没有时间戳，只能退回「把所有段都算上」的旧口径
            let hasTs = pts.contains { $0.ts > 0 }
            if pts.count >= 2 {
                for i in 1..<pts.count {
                    let a = CLLocation(latitude: pts[i - 1].lat, longitude: pts[i - 1].lng)
                    let b = CLLocation(latitude: pts[i].lat, longitude: pts[i].lng)
                    let d = a.distance(from: b)
                    let dt = Double(pts[i].ts - pts[i - 1].ts) / 1000.0
                    if !hasTs {
                        km += d
                        continue
                    }
                    // 超过 10 分钟的间隔是熄火/离网，不当作行驶；
                    // 速度低于 2KM/H 的是静止时的定位漂移，不能算里程（几百个点
                    // 各漂 5 米，一天能虚增好几公里）。
                    if dt > 0, dt < 600 {
                        let kph = d / dt * 3.6
                        if kph >= 2 {
                            km += d
                            movingSec += dt
                        }
                    }
                }
            }
            for p in pts {
                if p.kph > maxV { maxV = p.kph }
                if p.kph > 0 { sumV += p.kph; nV += 1 }
            }
            km = km / 1000.0

            let s = pts.first?.ts ?? 0
            let e = pts.last?.ts ?? 0
            var avg = 0.0
            if movingSec >= 30 {
                avg = km / (movingSec / 3600.0)
            } else if nV > 0 {
                avg = sumV / Double(nV)
            }

            out.append(Day(key: key,
                           date: dayFmt.date(from: key) ?? Date(),
                           count: pts.count,
                           km: km,
                           avgKph: avg,
                           maxKph: maxV,
                           startAt: s,
                           endAt: e,
                           movingSec: Int64(movingSec)))
        }
        out.sort { $0.key > $1.key }
        if out.count > 31 { return Array(out.prefix(31)) }
        return out
    }

    /// 清空本机轨迹（只删手机里的 JSON，车机与服务端不受影响）。
    func clear() {
        let fm = FileManager.default
        if let list = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            for u in list where u.pathExtension == "json" {
                try? fm.removeItem(at: u)
            }
        }
    }

    func countToday(now: Int64 = Int64(Date().timeIntervalSince1970)) -> Int {
        return loadPts(fileURL(dayFmt.string(from: Date(timeIntervalSince1970: TimeInterval(now))))).count
    }
}

// MARK: - 围栏仓库

/// 电子围栏。原版存服务端（geo.gis_id / geo.path / geo.type，增 geo.301502、
/// 删 geo.301503，条目里 gis_uuid 是唯一号）；这里没有那条写入接口，
/// 先存本机，结构照原版：多个、有名字、有半径、有显示开关。
final class FenceStore {

    struct Fence: Codable, Identifiable {
        var id: String
        var name: String
        var lat: Double        // WGS-84 原始坐标，画的时候再换算
        var lng: Double
        var radius: Double     // 米
        var on: Bool           // 是否参与越界判定
        var inAlert: Bool      // 入围栏报警（原版编辑页第一个开关，默认关）
        var outAlert: Bool     // 出围栏报警（原版编辑页第二个开关，默认开）

        init(id: String, name: String, lat: Double, lng: Double,
             radius: Double, on: Bool,
             inAlert: Bool = false, outAlert: Bool = true) {
            self.id = id
            self.name = name
            self.lat = lat
            self.lng = lng
            self.radius = radius
            self.on = on
            self.inAlert = inAlert
            self.outAlert = outAlert
        }

        enum CodingKeys: String, CodingKey {
            case id, name, lat, lng, radius, on, inAlert, outAlert
        }

        /// 1.39 才加 inAlert / outAlert。1.38 存下来的 fences.json 里没有这两个键，
        /// 直接合成解码会整条失败、老围栏全丢，所以这里逐键 decodeIfPresent。
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = (try? c.decode(String.self, forKey: .id)) ?? UUID().uuidString
            name = (try? c.decode(String.self, forKey: .name)) ?? "围栏"
            lat = (try? c.decode(Double.self, forKey: .lat)) ?? 0
            lng = (try? c.decode(Double.self, forKey: .lng)) ?? 0
            radius = (try? c.decode(Double.self, forKey: .radius)) ?? 500
            on = (try? c.decode(Bool.self, forKey: .on)) ?? true
            inAlert = (try? c.decode(Bool.self, forKey: .inAlert)) ?? false
            outAlert = (try? c.decode(Bool.self, forKey: .outAlert)) ?? true
        }
    }

    static let shared = FenceStore()

    private let url: URL
    private(set) var list: [Fence] = []

    private init() {
        let base = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        url = base.appendingPathComponent("fences.json")
        reload()
    }

    func reload() {
        guard let data = try? Data(contentsOf: url),
              let arr = try? JSONDecoder().decode([Fence].self, from: data) else {
            list = []
            return
        }
        list = arr
    }

    private func flush() {
        if let data = try? JSONEncoder().encode(list) {
            try? data.write(to: url, options: .atomic)
        }
    }

    /// 新增或更新。id 相同就替换。
    func save(_ f: Fence) {
        if let i = list.firstIndex(where: { $0.id == f.id }) {
            list[i] = f
        } else {
            list.append(f)
        }
        flush()
    }

    func remove(id: String) {
        list.removeAll { $0.id == id }
        flush()
    }

    func setOn(id: String, _ v: Bool) {
        if let i = list.firstIndex(where: { $0.id == id }) {
            list[i].on = v
            flush()
        }
    }

    /// 自动起名，对应原版 lang.map.geofence.gen_name（"围栏 N"）。
    func nextName() -> String {
        var n = list.count + 1
        var name = "围栏 " + String(n)
        while list.contains(where: { $0.name == name }) {
            n += 1
            name = "围栏 " + String(n)
        }
        return name
    }

    func makeNew(at lat: Double, lng: Double) -> Fence {
        return Fence(id: UUID().uuidString,
                     name: nextName(),
                     lat: lat, lng: lng,
                     radius: 500,
                     on: true)
    }

    // MARK: 越界判定（1.43：从地图页里拆出来，App 在前台就一直判）

    /// 一次判定的结果。
    struct Hit {
        var fence: Fence
        var inside: Bool      // 现在在圈内
        var changed: Bool     // 和上一次比变了；首次判定为 false
        var meters: Double    // 车到圆心的直线距离
    }

    /// 上一次每个围栏的内外状态。判定只在「状态翻转」时发一次，不会每 60 秒重复报。
    private var lastInside: [String: Bool] = [:]

    /// 用车的当前位置把所有开着的围栏判一遍。
    ///
    /// 车坐标和围栏圆心都是 WGS-84（画到地图上才换算），所以这里直接比，
    /// 距离是对的。`lat/lng` 传 0 表示没有定位，直接返回空。
    func evaluate(lat: Double, lng: Double) -> [Hit] {
        guard lat != 0, lng != 0, lat.isFinite, lng.isFinite else { return [] }
        let car = CLLocation(latitude: lat, longitude: lng)
        var out: [Hit] = []
        for f in list where f.on {
            guard f.lat != 0, f.lng != 0 else { continue }
            let d = car.distance(from: CLLocation(latitude: f.lat, longitude: f.lng))
            let inside = d <= f.radius
            let was = lastInside[f.id]
            lastInside[f.id] = inside
            out.append(Hit(fence: f,
                           inside: inside,
                           // 首次见到这个围栏（was == nil）不算「变化」，
                           // 否则一启动就会因为「本来就在圈外」炸一条报警
                           changed: (was.map { $0 != inside }) ?? false,
                           meters: d))
        }
        // 删掉的围栏把状态一起清掉，免得字典越积越大
        let live = Set(list.map { $0.id })
        lastInside = lastInside.filter { live.contains($0.key) }
        return out
    }
}

// MARK: - 车标

/// 地图上的车标。coordinate 必须 @objc dynamic，MKAnnotationView 才会跟着 KVO 移动。
final class CarPoint: NSObject, MKAnnotation {
    @objc dynamic var coordinate: CLLocationCoordinate2D
    var title: String?
    /// "mine"=我的车（主页/地图定位）；"replay"=历史轨迹回放的小车；"start"/"end"=起终点标记。
    var kind: String = "mine"

    init(_ c: CLLocationCoordinate2D, _ t: String, kind: String = "mine") {
        coordinate = c
        title = t
        self.kind = kind
        super.init()
    }
}

/// 绿色圆角方块 + 白色车图标，下面挂一条半透明名字标签 —— 和原版那个样式一致。
final class CarPinView: MKAnnotationView {

    override init(annotation: MKAnnotation?, reuseIdentifier: String?) {
        super.init(annotation: annotation, reuseIdentifier: reuseIdentifier)
        isEnabled = false
        canShowCallout = false
        backgroundColor = .clear
        centerOffset = CGPoint(x: 0, y: 14)
        if let p = annotation as? CarPoint {
            image = CarPinView.makeImage(p.title ?? "", replay: p.kind == "replay")
        }
    }

    required init?(coder aDecoder: NSCoder) {
        // 形参名是 aDecoder，不能写 a —— 写成 a 编译器会报 "cannot find 'a' in scope"
        super.init(coder: aDecoder)
        isEnabled = false
        backgroundColor = .clear
        centerOffset = CGPoint(x: 0, y: 14)
    }

    func setName(_ s: String, replay: Bool = false) {
        image = CarPinView.makeImage(s, replay: replay)
    }

    static func makeImage(_ name: String, replay: Bool = false) -> UIImage {
        // 回放小车：纯小车图标（不带名字标签），尺寸更小，贴近原版地图上的车标。
        if replay {
            let s: CGFloat = 34
            let renderer = UIGraphicsImageRenderer(size: CGSize(width: s, height: s))
            return renderer.image { _ in
                let green = UIColor(red: 0.10, green: 0.66, blue: 0.34, alpha: 1.0)
                let box = CGRect(x: 0, y: 0, width: s, height: s)
                let path = UIBezierPath(roundedRect: box, cornerRadius: 9)
                green.setFill(); path.fill()
                UIColor.white.setStroke(); path.lineWidth = 2; path.stroke()
                if let icon = UIImage(systemName: "car.fill")?
                    .withTintColor(.white, renderingMode: .alwaysOriginal) {
                    icon.draw(in: CGRect(x: 6, y: 6, width: s - 12, height: s - 12))
                }
            }
        }

        let w: CGFloat = 180
        let h: CGFloat = 64
        let renderer = UIGraphicsImageRenderer(size: CGSize(width: w, height: h))
        return renderer.image { _ in
            let green = UIColor(red: 0.10, green: 0.66, blue: 0.34, alpha: 1.0)

            let box = CGRect(x: w / 2 - 17, y: 2, width: 34, height: 34)
            let path = UIBezierPath(roundedRect: box, cornerRadius: 10)
            green.setFill()
            path.fill()
            UIColor.white.setStroke()
            path.lineWidth = 2
            path.stroke()

            if let icon = UIImage(systemName: "car.fill")?
                .withTintColor(.white, renderingMode: .alwaysOriginal) {
                icon.draw(in: CGRect(x: w / 2 - 11, y: 8, width: 22, height: 22))
            }

            let para = NSMutableParagraphStyle()
            para.alignment = .center
            let attrs: [NSAttributedString.Key: Any] = [
                .font: UIFont.systemFont(ofSize: 12, weight: .semibold),
                .foregroundColor: UIColor.white,
                .paragraphStyle: para
            ]
            let text = (name.isEmpty ? "我的车" : name) as NSString
            let tw = text.size(withAttributes: attrs).width
            let bw = min(w - 10, max(58, tw + 18))
            let bx = (w - bw) / 2

            UIColor(white: 0.05, alpha: 0.62).setFill()
            UIBezierPath(roundedRect: CGRect(x: bx, y: 41, width: bw, height: 19),
                         cornerRadius: 6).fill()
            text.draw(in: CGRect(x: 0, y: 42, width: w, height: 17), withAttributes: attrs)
        }
    }
}

// MARK: - 地图画布

/// 一个要画的围栏圆（已经换算成地图坐标）。
struct FenceRing {
    var key: String
    var center: CLLocationCoordinate2D
    var radius: Double
    var on: Bool
}

struct MapCanvas: UIViewRepresentable {

    var center: CLLocationCoordinate2D?
    var name: String
    var follow: Bool
    var recenter: Int
    var rings: [FenceRing]
    var track: [CLLocationCoordinate2D]
    var route: [CLLocationCoordinate2D]
    var mine: CLLocationCoordinate2D?
    var focusMine: Int
    var replayDot: CLLocationCoordinate2D?
    var satellite: Bool
    var traffic: Bool
    /// 1.39：把这一组点全部框进屏幕。历史轨迹页「切换」到地图时用它 ——
    /// 只靠 center 传一个点，跑了几十公里的一天会被裁掉大半条线。
    var fit: [CLLocationCoordinate2D] = []

    func makeCoordinator() -> Coord {
        return Coord()
    }

    private func same(_ a: CLLocationCoordinate2D?, _ b: CLLocationCoordinate2D?) -> Bool {
        guard let a = a, let b = b else { return false }
        return abs(a.latitude - b.latitude) < 0.0000001
            && abs(a.longitude - b.longitude) < 0.0000001
    }

    func makeUIView(context: Context) -> MKMapView {
        let mv = MKMapView()
        mv.delegate = context.coordinator
        mv.isZoomEnabled = true
        mv.isScrollEnabled = true
        mv.isRotateEnabled = false
        mv.isPitchEnabled = false
        mv.showsCompass = false
        mv.showsScale = false
        mv.showsBuildings = true
        mv.mapType = .standard
        mv.pointOfInterestFilter = .includingAll
        context.coordinator.lastRecenter = -99
        context.coordinator.lastFocusMine = 0
        return mv
    }

    func updateUIView(_ mv: MKMapView, context: Context) {
        let c = context.coordinator

        // 0. 图层：原版有 btnsatellite / btntraffic 两个开关
        let want: MKMapType = satellite ? .satellite : .standard
        if mv.mapType != want { mv.mapType = want }
        if mv.showsTraffic != traffic { mv.showsTraffic = traffic }

        // 1. 车标（我的车）。kind 区分：只找 "mine" 的，别把回放车当我的车。
        var pin: CarPoint?
        for a in mv.annotations {
            if let p = a as? CarPoint, p.kind == "mine" { pin = p; break }
        }
        if let p = center {
            if let a = pin {
                if a.title != name { a.title = name; (mv.view(for: a) as? CarPinView)?.setName(name) }
                if !same(a.coordinate, p) { a.coordinate = p }
            } else {
                mv.addAnnotation(CarPoint(p, name, kind: "mine"))
            }
        }

        // 2. 视野。只有「跟车」开着、或用户点了回正，才动镜头，
        //    否则用户自己拖开的视野会被下一次刷新拽回去。
        if let p = center {
            let forced = c.lastRecenter != recenter
            let moved = !same(c.lastCenter, p)
            if forced || (follow && moved) || c.lastRecenter == -99 {
                c.lastCenter = p
                c.lastRecenter = recenter
                mv.setRegion(MKCoordinateRegion(center: p,
                                                latitudinalMeters: 900,
                                                longitudinalMeters: 900),
                             animated: forced)
            }
        }

        // 3. 手机定位
        if focusMine > 0, c.lastFocusMine != focusMine, let m = mine {
            c.lastFocusMine = focusMine
            mv.setRegion(MKCoordinateRegion(center: m,
                                            latitudinalMeters: 900,
                                            longitudinalMeters: 900),
                         animated: true)
        }

        // 4. 围栏圆（可能是多个）。整组内容变了才重画。
        var ringKey = ""
        for r in rings { ringKey += r.key + "|" }
        if ringKey != c.lastRingKey {
            c.lastRingKey = ringKey
            for o in mv.overlays {
                if let ci = o as? MKCircle, ci.title == "fence" { mv.removeOverlay(ci) }
            }
            for r in rings {
                if !r.on { continue }
                let ci = MKCircle(center: r.center, radius: r.radius)
                ci.title = "fence"
                mv.addOverlay(ci)
            }
        }

        // 5. 轨迹线
        if track.count != c.lastTrackCount {
            c.lastTrackCount = track.count
            for o in mv.overlays {
                if let l = o as? MKPolyline, l.title == "track" { mv.removeOverlay(o) }
            }
            if track.count >= 2 {
                let line = MKPolyline(coordinates: track, count: track.count)
                line.title = "track"
                mv.addOverlay(line)
            }
        }

        // 6. 导航线
        if route.count != c.lastRouteCount {
            c.lastRouteCount = route.count
            for o in mv.overlays {
                if let l = o as? MKPolyline, l.title == "route" { mv.removeOverlay(o) }
            }
            if route.count >= 2 {
                let line = MKPolyline(coordinates: route, count: route.count)
                line.title = "route"
                mv.addOverlay(line)
            }
        }

        // 7. 回放点（绿色小汽车，跟着进度走）。用 annotation 而不是圆点，
        //    这样回放时能看见一辆车沿轨迹移动，和原版一致。
        var dotKey = "off"
        if let d = replayDot {
            dotKey = String(format: "%.6f,%.6f", d.latitude, d.longitude)
        }
        if dotKey != c.lastDotKey {
            c.lastDotKey = dotKey
            // 找到现有的回放车
            var rp: CarPoint?
            for a in mv.annotations {
                if let p = a as? CarPoint, p.kind == "replay" { rp = p; break }
            }
            if let d = replayDot {
                if let a = rp {
                    a.coordinate = d
                } else {
                    mv.addAnnotation(CarPoint(d, "", kind: "replay"))
                }
            } else if let a = rp {
                // 离开回放页，撤掉回放车
                mv.removeAnnotation(a)
            }
        }

        // 8. 视野自适应（历史轨迹页用）。整天的线要一次框进来，
        //    否则镜头停在起点，后面几十公里的轨迹全在屏幕外面。
        if fit.count != c.lastFitCount, fit.count >= 2 {
            c.lastFitCount = fit.count
            var rect = MKMapRect.null
            for p in fit {
                let pt = MKMapPoint(p)
                rect = rect.union(MKMapRect(x: pt.x, y: pt.y, width: 0, height: 0))
            }
            if !rect.isNull {
                mv.setVisibleMapRect(rect,
                                     edgePadding: UIEdgeInsets(top: 40, left: 40,
                                                               bottom: 40, right: 40),
                                     animated: false)
            }
        }
    }

    final class Coord: NSObject, MKMapViewDelegate {
        var lastCenter: CLLocationCoordinate2D?
        var lastRecenter = -99
        var lastFocusMine = 0
        var lastRingKey = ""
        var lastTrackCount = -1
        var lastRouteCount = -1
        var lastDotKey = ""
        var lastFitCount = -1

        func mapView(_ mapView: MKMapView, viewFor annotation: MKAnnotation) -> MKAnnotationView? {
            guard let p = annotation as? CarPoint else { return nil }
            let id = (p.kind == "replay") ? "replayPin" : "carPin"
            if let v = mapView.dequeueReusableAnnotationView(withIdentifier: id) as? CarPinView {
                v.annotation = p
                v.setName(p.title ?? "", replay: p.kind == "replay")
                return v
            }
            let v = CarPinView(annotation: p, reuseIdentifier: id)
            if p.kind == "replay" {
                v.centerOffset = .zero
            }
            return v
        }

        func mapView(_ mapView: MKMapView, rendererFor overlay: MKOverlay) -> MKOverlayRenderer {
            if let c = overlay as? MKCircle {
                let r = MKCircleRenderer(circle: c)
                // 围栏：原版颜色是 00FF00 描边 + 淡填充
                r.strokeColor = UIColor(red: 0.13, green: 0.77, blue: 0.37, alpha: 0.95)
                r.fillColor = UIColor(red: 0.13, green: 0.77, blue: 0.37, alpha: 0.12)
                r.lineWidth = 2
                return r
            }
            if let l = overlay as? MKPolyline {
                let r = MKPolylineRenderer(polyline: l)
                if l.title == "route" {
                    r.strokeColor = UIColor(red: 0.23, green: 0.51, blue: 0.97, alpha: 1.0)
                    r.lineWidth = 5
                } else {
                    r.strokeColor = UIColor(red: 0.98, green: 0.62, blue: 0.04, alpha: 1.0)
                    r.lineWidth = 4
                }
                r.lineCap = .round
                r.lineJoin = .round
                return r
            }
            return MKOverlayRenderer(overlay: overlay)
        }
    }
}

// MARK: - 地图页

/// 地图页弹出的面板。同一个视图只挂**一个** .sheet —— 挂多个的话
/// iOS 14 上只有最后一个生效。
/// 地图页上只还剩一个 .sheet —— 导航到车。围栏、轨迹、GPS 设置三个都改成
/// 整屏页面了（见 MapPanels.swift），因为它们都需要整屏高度。
private enum MapSheet: String, Identifiable {
    case navi
    var id: String { rawValue }
}

struct MapPage: View {

    @EnvironmentObject var e: AutoEngine
    @Binding var isPresented: Bool

    // 地图状态
    @State private var follow = true
    @State private var recenter = 0
    @State private var focusMine = 0
    @State private var satellite = false
    @State private var traffic = false
    @State private var track: [CLLocationCoordinate2D] = []
    @State private var route: [CLLocationCoordinate2D] = []
    @State private var replayDot: CLLocationCoordinate2D? = nil

    // 必须显式 = nil：有默认值才会被排除在 memberwise init 之外，
    // 否则 MapPage(isPresented:) 这个调用会变成缺参数。
    @State private var sheet: MapSheet? = nil
    @State private var hint = ""

    // 实时追踪
    @State private var tracking = false
    @State private var trackTimer: Timer? = nil
    @State private var distText = ""

    // 围栏
    @State private var fences: [FenceStore.Fence] = []
    @State private var inFence: [String: Bool] = [:]

    // 1.39：三个整屏页面（电子围栏列表 / 围栏编辑 / 历史轨迹 / GPS 功能设置）。
    // 用 ZStack 直接盖，不走 .sheet —— 这两个页面都需要整屏地图，sheet 只有
    // 半屏高度，而且同一个视图上再挂 presentation 在 iOS 14 上会互相顶掉。
    @State private var showFenceList = false
    @State private var showFenceEdit = false
    @State private var editFence: FenceStore.Fence? = nil
    @State private var showHistory = false
    @State private var showGpsSet = false

    // MARK: 数据

    private var carLatLng: (Double, Double)? {
        guard let c = e.car,
              let lat = Double(c.lat), let lng = Double(c.lng),
              lat != 0, lng != 0 else { return nil }
        return (lat, lng)
    }

    private var carCoord: CLLocationCoordinate2D? {
        guard let p = carLatLng else { return nil }
        // 车机给的是 WGS-84，地图要 GCJ-02，差 300~700 米
        return MapGeo.display(lat: p.0, lng: p.1)
    }

    private var mineCoord: CLLocationCoordinate2D? {
        let lat = e.loc.lat, lng = e.loc.lng
        guard lat != 0, lng != 0 else { return nil }
        return MapGeo.display(lat: lat, lng: lng)
    }

    /// 手机定位的原始坐标（WGS-84）。围栏要存原始值 —— 存换算后的 GCJ 再换算一次，
    /// 来回一折腾就漂出去几十米了。
    private var mineLatLng: (Double, Double)? {
        let lat = e.loc.lat, lng = e.loc.lng
        guard lat != 0, lng != 0 else { return nil }
        return (lat, lng)
    }

    /// 手机到车的直线距离。原版这个数叫 lloc.pcdis，显示在车辆卡上。
    private var phoneCarKm: Double? {
        guard let p = carLatLng else { return nil }
        let lat = e.loc.lat, lng = e.loc.lng
        guard lat != 0, lng != 0 else { return nil }
        let d = CLLocation(latitude: lat, longitude: lng)
            .distance(from: CLLocation(latitude: p.0, longitude: p.1))
        return d / 1000.0
    }

    private var rings: [FenceRing] {
        var out: [FenceRing] = []
        for f in fences {
            let c = MapGeo.display(lat: f.lat, lng: f.lng)
            let key = f.id + "," + String(format: "%.6f", c.latitude)
                + "," + String(format: "%.6f", c.longitude)
                + "," + String(Int(f.radius)) + "," + (f.on ? "1" : "0")
            out.append(FenceRing(key: key, center: c, radius: f.radius, on: f.on))
        }
        return out
    }

    private var carName: String {
        return e.devName.isEmpty ? "我的车" : e.devName
    }

    private var tid: String {
        return Store.shared.str(StoreKey.tid)
    }

    private var moving: Bool {
        return e.car?.moving ?? false
    }

    private func stamp(_ ms: Int64) -> String {
        if ms <= 0 { return "--" }
        let sec = ms > 100_000_000_000 ? ms / 1000 : ms
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        f.locale = Locale(identifier: "en_US_POSIX")
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(sec)))
    }

    private func hm(_ ms: Int64) -> String {
        if ms <= 0 { return "--:--" }
        let sec = ms > 100_000_000_000 ? ms / 1000 : ms
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        f.locale = Locale(identifier: "en_US_POSIX")
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(sec)))
    }

    private var voltText: String {
        guard let v = e.car?.volt, !v.isEmpty else { return "--" }
        if v.lowercased().contains("v") { return v }
        return v + "V"
    }

    private var tempText: String {
        guard let t = e.car?.temp, !t.isEmpty else { return "--" }
        return t + "°"
    }

    /// 四个整屏页面里有没有开着的。开着就要把状态栏那片也压成深色。
    private var pageOpen: Bool {
        return showFenceList || showFenceEdit || showHistory || showGpsSet
    }

    // MARK: 界面

    /// 布局：**地图在上，操作区在地图下方，两者不重叠**。
    ///
    /// 为什么不按原版那样把按钮浮在地图上：UIKit 的命中测试只认 UIView，
    /// SwiftUI 画出来的按钮不是 UIView。当一张全屏 MKMapView 在下面时，
    /// 点在这些"浮"按钮上的触摸会先被地图的手势识别器接走，表现就是
    /// 「点了没反应」。把操作区挪到地图外面，就不存在抢触摸的问题了。
    var body: some View {
        ZStack {
            VStack(spacing: 0) {
                mapZone
                panel
            }

            // 页面打开时先垫一层，把状态栏和 Home 指示条那两条也压成深色，
            // 否则整屏页只从安全区开始，上下会漏出地图页的边。
            if pageOpen {
                UI.bg.ignoresSafeArea()
            }

            if showFenceList {
                FenceListPage(onBack: {
                                  // 列表里可能删掉或关掉了围栏，退出去要把地图上的圈同步掉。
                                  showFenceList = false
                                  fences = FenceStore.shared.list
                              },
                              onAdd: { openFenceEdit(nil) },
                              onEdit: { f in openFenceEdit(f) })
            }

            if showFenceEdit {
                FenceEditPage(fence: editFence,
                              carLatLng: carLatLng,
                              mineLatLng: mineLatLng,
                              carTitle: carName,
                              onBack: {
                                  // 原版这个按钮就叫「返回列表」，所以退出去先看到列表，
                                  // 不是直接弹回地图页。
                                  showFenceEdit = false
                                  fences = FenceStore.shared.list
                                  showFenceList = true
                              },
                              onSaved: {
                                  showFenceEdit = false
                                  fences = FenceStore.shared.list
                                  showFenceList = true
                                  hint = "围栏已保存"
                              })
                    // 从「新建」切到「改另一个」时，SwiftUI 认为还是同一个视图、
                    // @State 不会重新初始化，会把上一个围栏的名字带过来。用 id 强制重建。
                    .id(editFence?.id ?? "new-fence")
            }

            if showHistory {
                HistoryPage(carCoord: carCoord,
                            carTitle: carName,
                            onBack: { showHistory = false })
            }

            if showGpsSet {
                GpsSetPage(onBack: { showGpsSet = false })
            }
        }
        .background(UI.bg)
        .appTheme()
        .sheet(item: $sheet) { _ in
            naviSheet
        }
        .onAppear {
            e.log("▶ 打开地图页")
            fences = FenceStore.shared.list
            if e.car == nil {
                e.refreshStatus()
            }
            updateDistance()
            checkFences()
            refreshTrackLine()
        }
        .onDisappear {
            stopTracking()
        }
    }

    private var mapZone: some View {
        MapCanvas(center: carCoord,
                  name: carName,
                  follow: follow,
                  recenter: recenter,
                  rings: rings,
                  track: track,
                  route: route,
                  mine: mineCoord,
                  focusMine: focusMine,
                  replayDot: replayDot,
                  satellite: satellite,
                  traffic: traffic)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .clipped()
    }

    private var panel: some View {
        VStack(spacing: 9) {
            HStack(spacing: 6) {
                panelLink("chevron.left", "返回") { isPresented = false }
                panelLink("location.fill", "我的位置") { jumpToMe() }
                panelLink("arrow.clockwise", "刷新") {
                    hint = "正在读取最新状态，最多等半分钟"
                    e.manualRefresh()
                    updateDistance()
                    // 引擎是每 2 秒读一次、最多 15 轮（30 秒）。轨迹线在这三个
                    // 时间点各补刷一次：车机回得快 4 秒就补上，回得慢也能覆盖到。
                    DispatchQueue.main.asyncAfter(deadline: .now() + 4.0) {
                        self.refreshTrackLine()
                    }
                    DispatchQueue.main.asyncAfter(deadline: .now() + 14.0) {
                        self.refreshTrackLine()
                    }
                    DispatchQueue.main.asyncAfter(deadline: .now() + 31.0) {
                        self.refreshTrackLine()
                    }
                }
                panelLink("map.fill", satellite ? "卫星" : "标准") {
                    satellite = !satellite
                    hint = satellite ? "已切成卫星图" : "已切回标准图"
                }
                panelLink("speedometer", traffic ? "路况开" : "路况") {
                    traffic = !traffic
                    hint = traffic ? "已打开实时路况" : "已关闭实时路况"
                }
                Spacer(minLength: 0)
            }

            if !hint.isEmpty {
                Text(hint)
                    .font(.system(size: 11))
                    .foregroundColor(UI.text)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(UI.card.opacity(0.96))
                    .cornerRadius(9)
            }

            infoCard
            actionRow
        }
        .padding(.horizontal, 12)
        .padding(.top, 4)
        .padding(.bottom, 10)
        .background(UI.bg)
    }

    /// 面板顶部的小文字按钮。整段（图标+字+内边距）都能点。
    private func panelLink(_ icon: String, _ text: String,
                           _ action: @escaping () -> Void) -> some View {
        Button {
            tapFeedback()
            action()
        } label: {
            HStack(spacing: 3) {
                Image(systemName: icon)
                    .font(.system(size: 10, weight: .bold))
                Text(text)
                    .font(.system(size: 11))
            }
            .foregroundColor(tracking && text == "实时追踪" ? UI.ok : UI.dim)
            .padding(.vertical, 8)
            .padding(.horizontal, 7)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    private var infoCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(carName)
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(UI.text)
                    .lineLimit(1)
                Spacer(minLength: 6)
                Text(moving ? "行驶" : "静止")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 2)
                    .background(moving ? UI.accent : UI.ok)
                    .cornerRadius(4)
                if !tid.isEmpty {
                    Text(tid)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(UI.dim)
                }
            }

            Divider().background(UI.line)

            HStack(spacing: 14) {
                infoItem("更新时间", stamp(e.car?.fetchedAt ?? 0))
            }
            HStack(spacing: 14) {
                infoItem("定位时间", stamp(e.car?.reportedAt ?? 0))
                if !distText.isEmpty {
                    Text(distText)
                        .font(.system(size: 11))
                        .foregroundColor(UI.accent)
                }
            }

            HStack(spacing: 14) {
                infoItem("电压", voltText)
                infoItem("温度", tempText)
                infoItem("速度", String(e.liveSpeedKph) + " km/h")
            }

            if !e.placeText.isEmpty {
                HStack(alignment: .top, spacing: 6) {
                    Text("地址")
                        .font(.system(size: 10))
                        .foregroundColor(UI.dim)
                        .frame(width: 34, alignment: .leading)
                    Text(e.placeText)
                        .font(.system(size: 11))
                        .foregroundColor(UI.text)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
            }
        }
        .padding(12)
        .background(UI.card.opacity(0.96))
        .cornerRadius(14)
    }

    private var actionRow: some View {
        HStack(spacing: 0) {
            actionBtn("location.north.line.fill", "实时追踪", tracking) { toggleTracking() }
            actionBtn("circle.dashed", "电子围栏", !fences.isEmpty) { openFence() }
            actionBtn("play.circle.fill", "历史轨迹", showHistory) { openHistory() }
            actionBtn("arrow.triangle.turn.up.right.diamond.fill", "导航到车",
                      !route.isEmpty) { openNavi() }
            actionBtn("car.fill", "车辆设置", showGpsSet) { showGpsSet = true }
        }
        .padding(.vertical, 6)
        .background(UI.card.opacity(0.96))
        .cornerRadius(14)
    }

    // MARK: 零件

    private func actionBtn(_ icon: String, _ text: String, _ on: Bool,
                           _ action: @escaping () -> Void) -> some View {
        Button {
            tapFeedback()
            action()
        } label: {
            VStack(spacing: 4) {
                ZStack {
                    Circle()
                        .stroke(on ? UI.ok : UI.accent, lineWidth: 2)
                        .frame(width: 42, height: 42)
                    Image(systemName: icon)
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundColor(on ? UI.ok : UI.accent)
                }
                Text(text)
                    .font(.system(size: 10))
                    .foregroundColor(on ? UI.ok : UI.text)
                    .lineLimit(1)
            }
            // 五等分整格都能点。少了这句，只有那 42 点的圆和几个字能点中。
            .frame(maxWidth: .infinity)
            .padding(.vertical, 4)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    private func infoItem(_ k: String, _ v: String) -> some View {
        HStack(spacing: 5) {
            Text(k)
                .font(.system(size: 10))
                .foregroundColor(UI.dim)
            Text(v)
                .font(.system(size: 11, design: .monospaced))
                .foregroundColor(UI.text)
            Spacer(minLength: 0)
        }
    }

    /// 每按一下就轻轻震一下。有震动说明点击确实收到了。
    private func tapFeedback() {
        let g = UIImpactFeedbackGenerator(style: .light)
        g.prepare()
        g.impactOccurred()
    }

    // MARK: 实时追踪（照原版 TrackFlowController）

    /// 原版是定时器循环：每 60 秒一轮，先发 303598、1.9 秒后读 203100 拿结果；
    /// 地图跟着车走，同时算手机到车的距离。
    ///
    /// 1.45 实测：303598 **不会**让车机额外应答一次。车通电时连测三轮，
    /// 车机的上报节奏始终是它自己的 46 秒（停车时 183 秒），一秒都没被提前。
    ///
    /// 1.47 订正：原版真正靠的是 **3011 端口的状态订阅**（`SendTcpStatus`），
    /// 车机一上报服务端就推过来 —— 那条通道已经接到 `AutoEngine.startLiveLink()`。
    /// 于是这里的 60 秒定时器只是「地图跟着车走」的补充，实际位置由推送实时更新；
    /// `manualRefresh()` 也同步收敛成原版的 `queryDevStForce`：只读 203100。
    private func toggleTracking() {
        if tracking {
            stopTracking()
            hint = "已停止实时追踪"
            e.log("▶ 停止实时追踪")
            return
        }
        tracking = true
        follow = true
        recenter += 1
        hint = "实时追踪已开 · 每 60 秒取一次最新位置"
        e.log("▶ 开始实时追踪（位置靠推送实时更新，60 秒补读一次 203100）")
        e.manualRefresh()
        trackTimer = Timer.scheduledTimer(withTimeInterval: 60.0, repeats: true) { _ in
            // 闭包里一律显式写 self：SXKC 是 struct，Swift 在 escaping 闭包中
            // 不允许裸引用成员。
            DispatchQueue.main.async {
                self.e.manualRefresh()
                self.updateDistance()
                self.checkFences()
                self.refreshTrackLine()
            }
        }
    }

    private func stopTracking() {
        tracking = false
        if let t = trackTimer {
            t.invalidate()
            trackTimer = nil
        }
    }

    /// 地图上那条今天走过的线。
    ///
    /// 1.39 把旧的轨迹 sheet 整块删掉时，只留下了 `track = []`，没人再往里填 ——
    /// 于是地图上什么都没有，看着就像「历史轨迹没显示」。这里补回来：
    /// 每次查到新位置、开页、手动刷新之后都重读一次本地轨迹库。
    private func refreshTrackLine() {
        track = TrackStore.shared.points(daysBack: 0)
    }

    private func updateDistance() {
        guard let km = phoneCarKm else {
            distText = ""
            return
        }
        if km < 1 {
            distText = String(format: "我离车 %d 米", Int(km * 1000))
        } else {
            distText = String(format: "我离车 %.1f 公里", km)
        }
    }

    // MARK: 电子围栏（照原版 GeoFenceController）

    /// 原版从地图页点「电子围栏」：一个围栏都没有时直接进编辑页新建；
    /// 已经有了就先出列表（列表右上角加号同样能新建）。
    private func openFence() {
        fences = FenceStore.shared.list
        if fences.isEmpty {
            openFenceEdit(nil)
        } else {
            showFenceList = true
        }
    }

    private func openFenceEdit(_ f: FenceStore.Fence?) {
        if f == nil, carLatLng == nil, mineLatLng == nil {
            hint = "还没有车辆坐标，先点「刷新」再建围栏"
            return
        }
        editFence = f
        showFenceEdit = true
    }

    /// 越界判定。原版由服务端判、推 ActionMapWarn；这里本地判，
    /// App 没开的时候就断（如实说明）。
    ///
    /// 1.39：按每个围栏自己的两个开关分别判 —— 入圈报警 / 出圈报警，
    /// 跟原版编辑页那两行 Toggle 一一对应。第一次见到这个围栏只记方向、
    /// 不报警，否则一打开地图页就会因为"本来就在圈外"炸一条通知出来。
    ///
    /// 1.43：判定搬到了 FenceStore.evaluate（App 在后台时的 60 秒那一轮也用它），
    /// 这里只负责把状态同步到界面、并在翻转时弹提示。
    private func checkFences() {
        guard let p = carLatLng else { return }
        let hits = FenceStore.shared.evaluate(lat: p.0, lng: p.1)
        for h in hits {
            inFence[h.fence.id] = h.inside
            guard h.changed else { continue }
            if !h.inside, h.fence.outAlert {
                alert("车辆离开围栏",
                      "「" + h.fence.name + "」已出圈，直线距离 "
                      + String(Int(h.meters)) + " 米")
            }
            if h.inside, h.fence.inAlert {
                alert("车辆进入围栏",
                      "「" + h.fence.name + "」已进圈，直线距离 "
                      + String(Int(h.meters)) + " 米")
            }
        }
    }

    private func alert(_ title: String, _ body: String) {
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        c.sound = .default
        let r = UNNotificationRequest(identifier: "fence-" + UUID().uuidString,
                                      content: c, trigger: nil)
        UNUserNotificationCenter.current().add(r, withCompletionHandler: nil)
        hint = title + "：" + body
        e.log("⚠ " + title + " " + body)
    }

    // MARK: 历史轨迹（照原版 HistoryListView）

    /// 整屏的轨迹页在 MapPanels.swift 的 HistoryPage 里（日期页签 + 四项小结 +
    /// 起止地点 + 地图回放）。这里只负责把当天已经画在地图上的线清掉再进去，
    /// 否则用户从轨迹页退回来，地图上还挂着上一次那条线。
    private func openHistory() {
        track = []
        replayDot = nil
        showHistory = true
    }

    // MARK: 导航到车（照原版 ActionMapNavi）

    private func openNavi() {
        if carCoord == nil {
            hint = "还没有车辆坐标，先点「刷新」"
            return
        }
        sheet = .navi
    }

    private var naviSheet: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("导航到车")
                    .font(.system(size: 18, weight: .bold))
                    .foregroundColor(UI.text)
                Spacer()
                Button("关闭") { sheet = nil }
                    .foregroundColor(UI.accent)
            }

            Text("原版是唤起手机里装的地图 App（高德 / 百度 / 腾讯），直接进「到车」的驾车路线。")
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
                .fixedSize(horizontal: false, vertical: true)

            naviRow("map.fill", "在 App 内算路线", "苹果算路，不跳出去") {
                sheet = nil
                calcRouteInApp()
            }
            naviRow("location.circle.fill", "用苹果地图打开", "系统地图，可导航可限速提醒") {
                sheet = nil
                openAppleMap()
            }
            naviRow("car.circle.fill", "用高德地图打开", "装了高德才会成功") {
                sheet = nil
                openThirdMap("iosamap://path?sourceApplication=SXKC&dlat=",
                             "dname=", "高德")
            }
            naviRow("mappin.circle.fill", "用百度地图打开", "装了百度才会成功") {
                sheet = nil
                openThirdMap("baidumap://map/direction?mode=driving&destination=latlng:",
                             "|name=", "百度")
            }
            naviRow("mappin.and.ellipse", "用腾讯地图打开", "装了腾讯才会成功") {
                sheet = nil
                openThirdMap("qqmap://map/routeplan?type=drive&to=",
                             "", "腾讯")
            }

            Spacer(minLength: 0)
        }
        .padding(18)
        .background(UI.bg.ignoresSafeArea())
        .appTheme()
    }

    private func naviRow(_ icon: String, _ title: String, _ sub: String,
                         _ action: @escaping () -> Void) -> some View {
        Button {
            tapFeedback()
            action()
        } label: {
            HStack(spacing: 10) {
                Image(systemName: icon)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(UI.accent)
                    .frame(width: 24)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 14))
                        .foregroundColor(UI.text)
                    Text(sub)
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.right")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundColor(UI.dim.opacity(0.6))
            }
            .padding(.vertical, 12)
            .padding(.horizontal, 14)
            .background(UI.card)
            .cornerRadius(10)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    /// 苹果地图：直接交给系统，不用拼 scheme。
    private func openAppleMap() {
        guard let p = carLatLng else { return }
        let g = MapGeo.display(lat: p.0, lng: p.1)
        let item = MKMapItem(placemark: MKPlacemark(coordinate: g))
        item.name = carName
        item.openInMaps(launchOptions: [
            MKLaunchOptionsDirectionsModeKey: MKLaunchOptionsDirectionsModeDriving
        ])
        e.log("▶ 用苹果地图导航到车")
    }

    /// 第三方地图。手机没装时 open 会失败，所以用 completion 判。
    /// 坐标给 GCJ-02：这几个地图 App 在中国大陆都按 GCJ 理解传入值。
    private func openThirdMap(_ head: String, _ tail: String, _ label: String) {
        guard let p = carLatLng else { return }
        let g = MapGeo.display(lat: p.0, lng: p.1)
        let lat = String(format: "%.6f", g.latitude)
        let lng = String(format: "%.6f", g.longitude)

        // 车名一般是中文，直接塞进 URL 会让 URL(string:) 返回 nil
        // （iOS 9 起严格校验），所以名字先单独做百分号编码。
        let qName = carName.addingPercentEncoding(
            withAllowedCharacters: .urlQueryAllowed) ?? "car"

        var s = ""
        if label == "高德" {
            s = head + lat + "&dlon=" + lng + "&" + tail + qName + "&dev=0&t=0"
        } else if label == "百度" {
            s = head + lat + "," + lng + tail + qName
                + "&coord_type=gcj02&src=ios.sxkc"
        } else {
            s = head + qName + "&tocoord=" + lat + "," + lng + "&referer=sxkc"
        }

        guard let url = URL(string: s) else {
            hint = label + "的地图链接拼错了"
            return
        }
        UIApplication.shared.open(url, options: [:]) { ok in
            if !ok {
                self.hint = "没打开" + label + "地图 —— 手机里可能没装这个 App"
            } else {
                self.hint = "已用" + label + "地图打开"
            }
        }
        e.log("▶ 唤起" + label + "地图：" + s)
    }

    private func calcRouteInApp() {
        guard let dst = carCoord else {
            hint = "还没有车辆坐标，先点「刷新」"
            return
        }
        guard let src = mineCoord else {
            hint = "还没拿到手机定位：回主界面把「定位」卡片的开关打开"
            return
        }
        hint = "正在算路…"

        let req = MKDirections.Request()
        req.source = MKMapItem(placemark: MKPlacemark(coordinate: src))
        req.destination = MKMapItem(placemark: MKPlacemark(coordinate: dst))
        req.transportType = .automobile
        req.requestsAlternateRoutes = false

        MKDirections(request: req).calculate { resp, err in
            DispatchQueue.main.async {
                guard let r = resp?.routes.first else {
                    self.hint = "没算出路：" + (err?.localizedDescription ?? "附近没有可用道路")
                    return
                }
                var coords = [CLLocationCoordinate2D](repeating: kCLLocationCoordinate2DInvalid,
                                                      count: r.polyline.pointCount)
                r.polyline.getCoordinates(&coords,
                                          range: NSRange(location: 0, length: r.polyline.pointCount))
                self.route = coords
                self.follow = false
                let km = r.distance / 1000.0
                let mins = Int(r.expectedTravelTime / 60.0)
                self.hint = String(format: "到车 %.1f 公里 · 约 %d 分钟", km, max(1, mins))
                self.e.log("▶ 导航到车 " + self.hint)
            }
        }
    }

    // MARK: 动作

    private func jumpToMe() {
        guard mineCoord != nil else {
            hint = "还没拿到手机定位：回主界面把「定位」卡片的开关打开"
            return
        }
        focusMine += 1
        follow = false
        hint = "镜头已跳到我的位置"
    }
}


// ==========================================================================
//  SXKC/UI/MapPanels.swift  ——  整屏页面：电子围栏、历史轨迹、GPS 功能设置
// ==========================================================================

//
//  MapPanels.swift
//  1.39：三个整屏页面 —— 电子围栏、历史轨迹、GPS 功能设置
//
//  这三个页面是照着原版 iOS（顺心控车 1.0.6）的截图 1:1 复刻的：
//
//   1. 电子围栏（fence）
//      整屏地图 + 底部面板：返回列表 / 保存 / 半径滑杆（0.5KM）/ 围栏名称 /
//      入围栏报警 / 出围栏报警。字段和安卓包里 GeoFenceController 用的那一组
//      完全对得上：geo.circle.lat / geo.circle.lng / geo.circle.radius /
//      geo.circle.reset / geo.geoname。
//
//   2. 历史轨迹（track）
//      顶部「切换」+ 横向日期页签（日期 + 当天里程）+ 四项小结（里程 / 时长 /
//      均速 / 最高速）+ 开始时间与位置 + 结束时间与位置。对应 HistoryListView
//      的 txndate / times / avgspd / maxspd / miles 五个字段。
//
//   3. GPS 功能设置（devcfg）
//      GPS 开关 / 电子围栏 / 隐私模式 三行开关 + 查询 / 保存两个按钮。
//      对应安卓包里 DataHelper.getcfg(dev, "config.devcfg.privacy") 和
//      parseVstStatus 里读的 gps_opn / gps_cls / gps_loc 三个状态位。
//
//  布局按截图，配色沿用本项目的深色主题 —— 其余界面都是深色，这里单独做白底
//  会跟整个 App 割裂。
//
//  另外有一处刻意和原版不一样、必须写清楚：
//  原版左侧那两个浮在地图上的圆按钮，这里挪进了底部面板。原因在 1.37 已经踩过：
//  SwiftUI 画的按钮不是 UIView，全屏 MKMapView 在下面时，触摸会先被地图的手势
//  识别器接走，表现就是「点了没反应」。放进面板里就不抢触摸了。
//

import SwiftUI
import MapKit

// MARK: - 公共零件

/// 整屏页面的顶栏：左返回箭头、居中标题、右侧一个动作（文字或图标）。
/// 原版三个页面都是这个样子，抽出来省得各写一遍。
struct PageTopBar: View {

    var title: String
    var rightText: String = ""
    var rightIcon: String = ""
    var onBack: () -> Void
    var onRight: (() -> Void)? = nil

    var body: some View {
        ZStack {
            Text(title)
                .font(.system(size: 17, weight: .semibold))
                .foregroundColor(.white)

            HStack(spacing: 0) {
                Button {
                    onBack()
                } label: {
                    Image(systemName: "arrow.left")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundColor(.white)
                        .frame(width: 48, height: 48)
                        .contentShape(Rectangle())
                }
                .buttonStyle(PlainButtonStyle())

                Spacer(minLength: 0)

                if let act = onRight {
                    Button {
                        act()
                    } label: {
                        rightLabel
                            .frame(width: 48, height: 48)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(PlainButtonStyle())
                }
            }
        }
        .frame(height: 48)
        .background(Color(red: 0.105, green: 0.105, blue: 0.118))
    }

    @ViewBuilder
    private var rightLabel: some View {
        if rightText.isEmpty {
            Image(systemName: rightIcon.isEmpty ? "plus" : rightIcon)
                .font(.system(size: 19, weight: .semibold))
                .foregroundColor(.white)
        } else {
            Text(rightText)
                .font(.system(size: 15))
                .foregroundColor(.white)
        }
    }
}

/// 毫秒时间戳 → "2026-11-14 01:10:59"（原版列表里就是这个格式）。
func mpStamp(_ ms: Int64) -> String {
    if ms <= 0 { return "--" }
    let sec = ms > 100_000_000_000 ? ms / 1000 : ms
    let f = DateFormatter()
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    f.locale = Locale(identifier: "en_US_POSIX")
    return f.string(from: Date(timeIntervalSince1970: TimeInterval(sec)))
}

/// "yyyyMMdd" → "11-14"（日期页签上那一行）。
func mpMonthDay(_ key: String) -> String {
    if key.count >= 8 {
        let m = key.index(key.startIndex, offsetBy: 4)
        let d = key.index(key.startIndex, offsetBy: 6)
        return String(key[m..<d]) + "-" + String(key[d...])
    }
    return key
}

// MARK: - 1. 电子围栏编辑页

/// 整屏地图 + 底部面板。新建和修改用的是同一个页面：传 fence 就是改，传 nil 就是新建。
struct FenceEditPage: View {

    @EnvironmentObject var e: AutoEngine

    private let editingId: String?
    private let carLatLng: (Double, Double)?
    private let mineLatLng: (Double, Double)?
    private let carTitle: String
    private let onBack: () -> Void
    private let onSaved: () -> Void

    @State private var name: String
    @State private var radiusKm: Double
    @State private var centerLat: Double
    @State private var centerLng: Double
    @State private var inAlert: Bool
    @State private var outAlert: Bool
    @State private var tip = ""

    // 视野控制：recenter 变一次就是把镜头拉回车；focusMine 变一次是拉回我的位置。
    @State private var recenter = 0
    @State private var focusMine = 0

    init(fence: FenceStore.Fence?,
         carLatLng: (Double, Double)?,
         mineLatLng: (Double, Double)?,
         carTitle: String,
         onBack: @escaping () -> Void,
         onSaved: @escaping () -> Void) {

        self.editingId = fence?.id
        self.carLatLng = carLatLng
        self.mineLatLng = mineLatLng
        self.carTitle = carTitle
        self.onBack = onBack
        self.onSaved = onSaved

        let seed = carLatLng ?? mineLatLng ?? (0.0, 0.0)
        _name = State(initialValue: fence?.name ?? FenceStore.shared.nextName())
        _radiusKm = State(initialValue: (fence?.radius ?? 500.0) / 1000.0)
        _centerLat = State(initialValue: fence?.lat ?? seed.0)
        _centerLng = State(initialValue: fence?.lng ?? seed.1)
        _inAlert = State(initialValue: fence?.inAlert ?? false)
        _outAlert = State(initialValue: fence?.outAlert ?? true)
    }

    // MARK: 坐标

    private var carCoord: CLLocationCoordinate2D? {
        guard let p = carLatLng, p.0 != 0, p.1 != 0 else { return nil }
        return MapGeo.display(lat: p.0, lng: p.1)
    }

    private var mineCoord: CLLocationCoordinate2D? {
        guard let p = mineLatLng, p.0 != 0, p.1 != 0 else { return nil }
        return MapGeo.display(lat: p.0, lng: p.1)
    }

    /// 地图镜头。有车就对着车，没车就对着圆心 —— 否则会飘到几内亚湾。
    private var mapCenter: CLLocationCoordinate2D {
        if let c = carCoord { return c }
        if centerLat != 0 || centerLng != 0 {
            return MapGeo.display(lat: centerLat, lng: centerLng)
        }
        return CLLocationCoordinate2D(latitude: 24.8741, longitude: 118.6757)
    }

    private var rings: [FenceRing] {
        let c = MapGeo.display(lat: centerLat, lng: centerLng)
        let key = String(format: "edit,%.6f,%.6f,%.0f",
                         c.latitude, c.longitude, radiusKm * 1000.0)
        return [FenceRing(key: key, center: c, radius: radiusKm * 1000.0, on: true)]
    }

    // MARK: 界面

    var body: some View {
        VStack(spacing: 0) {
            PageTopBar(title: "电子围栏", onBack: onBack)

            MapCanvas(center: mapCenter,
                      name: carTitle,
                      follow: false,
                      recenter: recenter,
                      rings: rings,
                      track: [],
                      route: [],
                      mine: mineCoord,
                      focusMine: focusMine,
                      replayDot: nil,
                      satellite: false,
                      traffic: false)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .clipped()

            bottomPanel
        }
        .background(UI.bg)
    }

    private var bottomPanel: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Button {
                    onBack()
                } label: {
                    Text("返回列表")
                        .font(.system(size: 16))
                        .foregroundColor(UI.accent)
                        .padding(.vertical, 11)
                        .contentShape(Rectangle())
                }
                .buttonStyle(PlainButtonStyle())

                Spacer(minLength: 0)

                roundBtn("location.fill") { centerOnMine() }
                roundBtn("car.fill") { centerOnCar() }

                Spacer(minLength: 0)

                Button {
                    save()
                } label: {
                    Text("保存")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundColor(UI.accent)
                        .padding(.vertical, 11)
                        .contentShape(Rectangle())
                }
                .buttonStyle(PlainButtonStyle())
            }
            .padding(.horizontal, 12)

            rowLine

            // 半径：原版滑杆右端直接跟一个「0.5KM」。范围 0.1~5.0 公里、步长 0.1，
            // 和 GeoFenceController 那边默认 500 米、上限 5000 米、步长 100 一致。
            HStack(spacing: 10) {
                Text("半径")
                    .font(.system(size: 15))
                    .foregroundColor(UI.text)
                    .frame(width: 68, alignment: .leading)

                Slider(value: $radiusKm, in: 0.1...5.0, step: 0.1)
                    .accentColor(UI.accent)

                Text(String(format: "%.1fKM", radiusKm))
                    .font(.system(size: 14))
                    .foregroundColor(UI.text)
                    .frame(width: 62, alignment: .trailing)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 4)

            rowLine

            HStack(spacing: 10) {
                Text("围栏名称")
                    .font(.system(size: 15))
                    .foregroundColor(UI.text)
                    .frame(width: 68, alignment: .leading)

                TextField("围栏名称", text: $name)
                    .font(.system(size: 15))
                    .foregroundColor(UI.text)
                    .accentColor(UI.accent)
                    .padding(.vertical, 9)
                    .padding(.horizontal, 10)
                    .background(UI.cardHi)
                    .cornerRadius(7)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 4)

            rowLine

            switchRow("入围栏报警", $inAlert)
            rowLine
            switchRow("出围栏报警", $outAlert)

            if !tip.isEmpty {
                Text(tip)
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 14)
                    .padding(.bottom, 4)
            }
        }
        .padding(.top, 2)
        .padding(.bottom, 6)
        .background(UI.card)
    }

    private var rowLine: some View {
        Rectangle()
            .fill(UI.line)
            .frame(height: 1)
            .padding(.leading, 14)
    }

    private func roundBtn(_ icon: String, _ act: @escaping () -> Void) -> some View {
        Button {
            act()
        } label: {
            Image(systemName: icon)
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(UI.accent)
                .frame(width: 34, height: 34)
                .background(UI.cardHi)
                .clipShape(Circle())
                .contentShape(Circle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    private func switchRow(_ label: String, _ bind: Binding<Bool>) -> some View {
        HStack(spacing: 10) {
            Text(label)
                .font(.system(size: 15))
                .foregroundColor(UI.text)
            Spacer(minLength: 0)
            Toggle("", isOn: bind)
                .labelsHidden()
                .toggleStyle(SwitchToggleStyle(tint: UI.accent))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
    }

    // MARK: 动作

    private func centerOnCar() {
        guard let p = carLatLng, p.0 != 0 else {
            tip = "还没拿到车的位置，回地图页点一下「刷新」"
            return
        }
        centerLat = p.0
        centerLng = p.1
        recenter += 1
        tip = "圆心已放到车的位置"
    }

    private func centerOnMine() {
        guard let p = mineLatLng, p.0 != 0 else {
            tip = "还没拿到手机定位，回主界面把「定位」打开"
            return
        }
        centerLat = p.0
        centerLng = p.1
        focusMine += 1
        tip = "圆心已放到我的位置"
    }

    private func save() {
        if centerLat == 0 && centerLng == 0 {
            tip = "还没有圆心：先点上面的手机或车图标"
            return
        }
        let raw = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalName = raw.isEmpty ? FenceStore.shared.nextName() : raw

        let f = FenceStore.Fence(id: editingId ?? UUID().uuidString,
                                 name: finalName,
                                 lat: centerLat,
                                 lng: centerLng,
                                 radius: radiusKm * 1000.0,
                                 on: true,
                                 inAlert: inAlert,
                                 outAlert: outAlert)
        FenceStore.shared.save(f)
        e.log("▶ 保存围栏「" + finalName + "」半径 "
              + String(Int(radiusKm * 1000)) + " 米")
        onSaved()
    }
}

// MARK: - 2. 电子围栏列表页

/// 原版从地图页点「电子围栏」先进这张列表，右上角加号进编辑页。
struct FenceListPage: View {

    @EnvironmentObject var e: AutoEngine

    var onBack: () -> Void
    var onAdd: () -> Void
    var onEdit: (FenceStore.Fence) -> Void

    @State private var list: [FenceStore.Fence] = []

    var body: some View {
        VStack(spacing: 0) {
            PageTopBar(title: "电子围栏",
                       rightIcon: "plus",
                       onBack: onBack,
                       onRight: onAdd)

            ScrollView {
                VStack(spacing: 10) {
                    if list.isEmpty {
                        VStack(spacing: 10) {
                            Image(systemName: "circle.dashed")
                                .font(.system(size: 34))
                                .foregroundColor(UI.dim)
                            Text("还没有围栏")
                                .font(.system(size: 14))
                                .foregroundColor(UI.text)
                            Text("点右上角「+」新建一个，圆心默认放在车的位置")
                                .font(.system(size: 12))
                                .foregroundColor(UI.dim)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 60)
                    } else {
                        ForEach(list) { f in
                            fenceRow(f)
                        }
                        Text("点一条进去改半径和报警；长按删除。")
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                            .padding(.top, 6)
                    }
                }
                .padding(14)
            }
        }
        .background(UI.bg)
        .onAppear {
            FenceStore.shared.reload()
            list = FenceStore.shared.list
        }
    }

    private func fenceRow(_ f: FenceStore.Fence) -> some View {
        // 整行不用 Button 包：里面已经有一个 Toggle 了，Button 套 Toggle 的时候
        // 点开关会连带把行点击也触发一次（一按就跳进编辑页，开关反而拨不动）。
        HStack(spacing: 10) {
            Image(systemName: "circle.dashed")
                .font(.system(size: 16, weight: .semibold))
                .foregroundColor(f.on ? UI.ok : UI.dim)
                .frame(width: 24)

            VStack(alignment: .leading, spacing: 3) {
                Text(f.name)
                    .font(.system(size: 15))
                    .foregroundColor(UI.text)
                Text(radiusText(f.radius) + " · "
                     + (f.inAlert ? "入圈报警" : "入圈静默") + " / "
                     + (f.outAlert ? "出圈报警" : "出圈静默"))
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
            }

            Spacer(minLength: 0)

            Toggle("", isOn: Binding(
                get: { f.on },
                set: { v in
                    FenceStore.shared.setOn(id: f.id, v)
                    list = FenceStore.shared.list
                }))
                .labelsHidden()
                .toggleStyle(SwitchToggleStyle(tint: UI.ok))

            Image(systemName: "chevron.right")
                .font(.system(size: 11, weight: .bold))
                .foregroundColor(UI.dim.opacity(0.6))
        }
        .padding(12)
        .background(UI.card)
        .cornerRadius(11)
        .contentShape(Rectangle())
        .onTapGesture { onEdit(f) }
        .contextMenu {
            Button("删除这个围栏") {
                FenceStore.shared.remove(id: f.id)
                list = FenceStore.shared.list
                e.log("▶ 删除围栏「" + f.name + "」")
            }
        }
    }

    private func radiusText(_ m: Double) -> String {
        if m >= 1000 {
            return String(format: "%.1f 公里", m / 1000.0)
        }
        return String(Int(m)) + " 米"
    }
}

// MARK: - 3. 历史轨迹页

/// 原版：顶部「切换」，下面一排日期页签（每个页签两行：日期 + 当天里程），
/// 选中那天在下面出四项小结和起止时间地点。「切换」在本版是列表 ↔ 地图。
struct HistoryPage: View {

    @EnvironmentObject var e: AutoEngine

    // 2.44：里程数字统一看 B 账号（菱菱邦）里程表，路线回放才看 A 账号轨迹。
    @ObservedObject private var llb = LLBStore.shared

    var carCoord: CLLocationCoordinate2D?
    var carTitle: String
    var onBack: () -> Void

    @State private var days: [TrackStore.Day] = []
    @State private var sel = 0
    @State private var mapMode = false

    // 1.40：从车机补历史
    @State private var syncing = false
    @State private var syncNote = ""

    @State private var raw: [TrackStore.Pt] = []
    @State private var pts: [CLLocationCoordinate2D] = []
    @State private var idx: Double = 0
    @State private var playing = false
    @State private var timer: Timer? = nil

    // 2.43：当天按「行程」分段（一条一条），不再是整条合并。
    @State private var trips: [TrackStore.Trip] = []
    // 点开的是第几条（nil = 没点开，还在列表）。
    @State private var opened: Int? = nil

    // 2.47：服务端真行程（901010）。列表里那「一条一条」的里程/最高速/起止地址
    // 用它直接展示 —— 和原版数据完全对齐，不再是本地电压+静止阈值切出来的近似。
    @State private var svcTrips: [CarAPI.HistoryTrip] = []
    @State private var svcLoaded = false

    // 逆地理结果缓存，key 是「天 + 起止标记」。
    @State private var places: [String: String] = [:]

    var body: some View {
        VStack(spacing: 0) {
            if let o = opened {
                // 点开了某一条行程 → 只看这一条的回放
                PageTopBar(title: tripTitle(o),
                           rightText: "",
                           onBack: { closeTrip() })
                replayPage
            } else {
                PageTopBar(title: "历史轨迹",
                           rightText: days.isEmpty ? "" : "切换",
                           onBack: onBack,
                           onRight: { mapMode = !mapMode })

                if days.isEmpty {
                    emptyView
                } else {
                    dayTabs
                    if mapMode {
                        ScrollView {
                            VStack(spacing: 12) {
                                mapBox()
                                footNote
                            }
                            .padding(14)
                        }
                    } else {
                        tripList
                    }
                }
            }
        }
        .background(UI.bg)
        .onAppear {
            load()
            // 1.42：不再只在「本机一条都没有」时才去要。
            // 本机记录的只是 App 开着那几段，服务端那份才是整天完整的，
            // 所以进来就对一次（10 分钟内重复进页面不再打请求）。
            autoSyncFromCar()
        }
        .onDisappear { stopTimer() }
    }

    // MARK: 顶部页签

    private var dayTabs: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 0) {
                // 不用 Array(enumerated()) —— 它的元素是元组，而 KeyPath 不能
                // 指向元组成员（\.element.key 编译不过）。用下标最省事。
                ForEach(days.indices, id: \.self) { i in
                    tabCell(i, days[i])
                }
            }
            .padding(.horizontal, 4)
        }
        .frame(height: 62)
        .background(UI.card)
    }

    private func tabCell(_ i: Int, _ d: TrackStore.Day) -> some View {
        let on = (i == sel)
        return Button {
            sel = i
            loadDay()
        } label: {
            VStack(spacing: 2) {
                Text(mpMonthDay(d.key))
                    .font(.system(size: 15, weight: on ? .semibold : .regular))
                    .foregroundColor(on ? UI.bad : UI.text)
                Text(dayKmText(d))
                    .font(.system(size: 11))
                    .foregroundColor(on ? UI.bad : UI.dim)
            }
            .frame(width: 76)
            .padding(.vertical, 6)
            .contentShape(Rectangle())
            .overlay(
                Rectangle()
                    .fill(on ? UI.bad : Color.clear)
                    .frame(height: 2),
                alignment: .bottom
            )
        }
        .buttonStyle(PlainButtonStyle())
    }

    // MARK: 当天行程列表（2.43：一条一条，可点开）

    private var tripList: some View {
        ScrollView {
            if !svcLoaded && svcTrips.isEmpty {
                // 2.47：服务端行程还没回来，先给个读取态，别闪"没有行程"
                VStack(spacing: 10) {
                    ProgressView()
                        .progressViewStyle(CircularProgressViewStyle())
                    Text("正在读取行程…")
                        .font(.system(size: 13))
                        .foregroundColor(UI.dim)
                }
                .padding(.top, 40)
                .frame(maxWidth: .infinity)
            } else if svcTrips.isEmpty && trips.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "map.fill")
                        .font(.system(size: 30))
                        .foregroundColor(UI.dim)
                    Text("这天没有分段的行程")
                        .font(.system(size: 13))
                        .foregroundColor(UI.text)
                    Text("可能只有零星几个点、没连成一段；\n点右上「切换」看整天的轨迹线。")
                        .font(.system(size: 12))
                        .foregroundColor(UI.dim)
                        .multilineTextAlignment(.center)
                }
                .padding(.top, 40)
                .frame(maxWidth: .infinity)
            } else if !svcTrips.isEmpty {
                // 2.47：服务端行程（901010），一条条和原版对上
                VStack(spacing: 12) {
                    ForEach(svcTrips.indices, id: \.self) { i in
                        svcTripCard(i, svcTrips[i])
                    }
                    footNote
                }
                .padding(14)
            } else {
                VStack(spacing: 12) {
                    ForEach(trips.indices, id: \.self) { i in
                        tripCard(i, trips[i])
                    }
                    footNote
                }
                .padding(14)
            }
        }
    }

    /// 2.47：服务端行程卡片。里程/最高速/起止地址直接用 901010 给的，不再本地重算。
    private func svcTripCard(_ i: Int, _ t: CarAPI.HistoryTrip) -> some View {
        return Button {
            openSvcTrip(i)
        } label: {
            VStack(alignment: .leading, spacing: 10) {
                // 第一行：序号 + 开始时间
                HStack(spacing: 6) {
                    Text("第\(i + 1)段")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(UI.bad)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(UI.bad.opacity(0.12))
                        .clipShape(Capsule())
                    Text(mpStamp(t.startSec * 1000))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(UI.text)
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(UI.dim)
                }

                // 第二行：里程 / 时长 / 均速 / 最高速（照原版带标签）
                HStack(spacing: 0) {
                    statCell("flag.fill", svcKmText(t), UI.text)
                    statCell("clock", svcDurText(t), UI.text)
                    statCell("speedometer", svcAvgText(t), UI.text, tag: "平均")
                    statCell("exclamationmark.circle.fill", svcMaxText(t), UI.bad, tag: "最高")
                }

                Rectangle().fill(UI.line).frame(height: 1)

                // 第三行：起止地址（服务端逆地理好的，直接展示，不用本地再反查）
                VStack(alignment: .leading, spacing: 4) {
                    svcPlaceLine("起", t.startAddr)
                    svcPlaceLine("止", t.endAddr)
                }
            }
            .padding(12)
            .background(UI.card)
            .cornerRadius(11)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    private func svcPlaceLine(_ prefix: String, _ addr: String) -> some View {
        HStack(alignment: .top, spacing: 0) {
            Text(prefix + "：")
                .font(.system(size: 12))
                .foregroundColor(UI.dim)
            Text(addr.isEmpty ? "--" : addr)
                .font(.system(size: 12))
                .foregroundColor(addr.isEmpty ? UI.dim : UI.text)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
    }

    private func tripCard(_ i: Int, _ t: TrackStore.Trip) -> some View {
        let key = (cur?.key ?? "") + "-t" + String(i)
        return Button {
            openTrip(i)
        } label: {
            VStack(alignment: .leading, spacing: 10) {
                // 第一行：序号 + 出发时间
                HStack(spacing: 6) {
                    Text("第\(i + 1)段")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(UI.bad)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(UI.bad.opacity(0.12))
                        .clipShape(Capsule())
                    Text(mpStamp(t.startAt))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(UI.text)
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(UI.dim)
                }

                // 第二行：四项小结（里程/时长/平均/最高，照原版带文字标签）
                HStack(spacing: 0) {
                    statCell("flag.fill", tripKmText(t), UI.text)
                    statCell("clock", tripDurText(t), UI.text)
                    statCell("speedometer", tripAvgText(t), UI.text, tag: "平均")
                    statCell("exclamationmark.circle.fill", tripMaxText(t), UI.bad, tag: "最高")
                }

                Rectangle().fill(UI.line).frame(height: 1)

                // 第三行：起止位置
                VStack(alignment: .leading, spacing: 4) {
                    placeLine(key + "-0", prefix: "起")
                    placeLine(key + "-1", prefix: "止")
                }
            }
            .padding(12)
            .background(UI.card)
            .cornerRadius(11)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    private func statCell(_ icon: String, _ text: String, _ color: Color, tag: String? = nil) -> some View {
        HStack(spacing: 3) {
            Image(systemName: icon)
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(color)
            if let tag = tag {
                Text(tag)
                    .font(.system(size: 10))
                    .foregroundColor(UI.dim)
            }
            Text(text)
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(color)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity)
    }

    private func placeLine(_ key: String, prefix: String = "位置") -> some View {
        HStack(alignment: .top, spacing: 0) {
            Text(prefix + "：")
                .font(.system(size: 12))
                .foregroundColor(UI.dim)
            Text(places[key] ?? "定位中…")
                .font(.system(size: 12))
                .foregroundColor(places[key] == nil ? UI.dim : UI.text)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
    }

    // MARK: 单条回放页

    /// 2.47：整屏回放 —— 原版 mapHistoryList 是 750×1200 的整屏地图，
    /// 底部悬浮播放条。之前是 260pt 小卡片，小车几乎"没在动"，观感差。
    /// 这里改成整屏 MapCanvas + 悬浮在底部的播放条，小车沿轨迹移动清晰可见。
    private var replayPage: some View {
        ZStack(alignment: .bottom) {
            MapCanvas(center: nil,
                      name: carTitle,
                      follow: false,
                      recenter: 0,
                      rings: [],
                      track: pts,
                      route: [],
                      mine: nil,
                      focusMine: 0,
                      replayDot: curCoord,
                      satellite: false,
                      traffic: false,
                      fit: pts)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .clipped()
                .ignoresSafeArea(edges: .bottom)

            replayBar
                .padding(.horizontal, 12)
                .padding(.bottom, 10)
        }
    }

    // MARK: 地图（「切换」之后）

    private func mapBox(replay: Bool = false) -> some View {
        MapCanvas(center: nil,
                  name: carTitle,
                  follow: false,
                  recenter: 0,
                  rings: [],
                  track: pts,
                  route: [],
                  mine: nil,
                  focusMine: 0,
                  replayDot: replay ? curCoord : nil,
                  satellite: false,
                  traffic: false,
                  fit: pts)
            .frame(height: 260)
            .clipped()
            .cornerRadius(11)
    }

    private var replayBar: some View {
        VStack(spacing: 6) {
            HStack(spacing: 10) {
                Button {
                    togglePlay()
                } label: {
                    Image(systemName: playing ? "pause.fill" : "play.fill")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundColor(.white)
                        .frame(width: 34, height: 34)
                        .background(UI.accent)
                        .clipShape(Circle())
                        .contentShape(Circle())
                }
                .buttonStyle(PlainButtonStyle())

                Slider(value: Binding(
                    get: { idx },
                    set: { v in
                        idx = v
                        stopTimer()
                    }), in: 0...Double(max(1, raw.count - 1)))
                    .accentColor(UI.warn)

                Text(kphText)
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                    .foregroundColor(UI.warn)
                    .frame(width: 66, alignment: .trailing)
            }

            HStack {
                Text(curPt == nil ? "--" : mpStamp(curPt?.ts ?? 0))
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(UI.dim)
                Spacer(minLength: 0)
                Text("\(curIdx + 1) / \(raw.count)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(UI.dim)
            }
        }
        .padding(10)
        .background(UI.card)
        .cornerRadius(11)
    }

    private var footNote: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("本机只记得住 App 开着的那段。更早的可以从车机服务端补回来 —— 只查不写，不动车。")
                .font(.system(size: 10))
                .foregroundColor(UI.dim)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            syncBtn
            if !syncNote.isEmpty {
                Text(syncNote)
                    .font(.system(size: 10))
                    .foregroundColor(UI.ok)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    /// 从车机补最近 7 天。走 901011（只读），不会叫醒车机、也不改配置。
    private var syncBtn: some View {
        Button {
            syncFromCar()
        } label: {
            HStack(spacing: 6) {
                Image(systemName: syncing ? "arrow.triangle.2.circlepath" : "icloud.and.arrow.down")
                    .font(.system(size: 12, weight: .semibold))
                Text(syncing ? "正在取…" : "从车机补最近 7 天")
                    .font(.system(size: 12, weight: .semibold))
            }
            .foregroundColor(UI.accent)
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(UI.card)
            .cornerRadius(9)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
        .disabled(syncing)
    }

    /// 进页面自动补一次。10 分钟内重复进页面不再打请求 ——
    /// 每次 7 条 901011，虽然只读，也没必要反复问。
    private func autoSyncFromCar() {
        let k = "hist_auto_sync_at"
        let last = UserDefaults.standard.double(forKey: k)
        let now = Date().timeIntervalSince1970
        if now - last < 600 { return }
        UserDefaults.standard.set(now, forKey: k)
        syncFromCar()
    }

    private func syncFromCar() {
        guard !syncing else { return }
        syncing = true
        syncNote = "正在向车机要最近 30 天…（先出最近的，边补边显示）"
        e.syncHistory(days: 30, progress: { got in
            // 边补边刷新：补到第一天就能看见，不用等 30 条全部问完
            if got == 1 {
                self.syncNote = "已经在出最近的几天…"
                self.load()
            }
        }, done: { got in
            // 这里是 escaping 闭包，struct 里必须显式写 self
            self.syncing = false
            self.load()
            if got < 0 {
                self.syncNote = "没有有效会话，回设置里重新登录一次再试"
            } else if got == 0 {
                // 分两种：本来就空，还是「本机已经有了所以没再拉」
                self.syncNote = self.days.isEmpty
                    ? "车机那边这 30 天没有轨迹。（详情看运行日志里的「历史」几行）"
                    : "本机已经是最新的（30 天都在），没重复去拉"
            } else {
                self.syncNote = "补到 " + String(got) + " 天，已按天列出来"
            }
        })
    }

    private var emptyView: some View {
        ScrollView {
            VStack(spacing: 10) {
                Image(systemName: "map.fill")
                    .font(.system(size: 34))
                    .foregroundColor(UI.dim)
                Text("本机还没有轨迹")
                    .font(.system(size: 14))
                    .foregroundColor(UI.text)
                Text("进来会自动向车机服务端要最近 30 天（901011），补到就按天列出来。\n本机自己记的那些点只有 App 正在跑时才有，服务端那份才是完整的。")
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                syncBtn
                    .padding(.top, 2)
                if !syncNote.isEmpty {
                    Text(syncNote)
                        .font(.system(size: 11))
                        .foregroundColor(UI.ok)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(30)
            .frame(maxWidth: .infinity)
        }
    }

    // MARK: 数据

    private var cur: TrackStore.Day? {
        if sel < 0 || sel >= days.count { return nil }
        return days[sel]
    }

    // 2.47：服务端行程的四项文本。里程/最高速直接用 901010 给的（最准），
    // 时长 = 熄火−点火，均速 = 里程÷时长。
    private func svcKmText(_ t: CarAPI.HistoryTrip) -> String {
        guard t.km > 0.01 else { return "—" }
        return String(format: "%.1fKM", t.km)
    }

    private func svcDurText(_ t: CarAPI.HistoryTrip) -> String {
        let sec = t.endSec - t.startSec
        guard sec > 0 else { return "--" }
        return String(sec / 60) + "分" + String(sec % 60) + "秒"
    }

    private func svcAvgText(_ t: CarAPI.HistoryTrip) -> String {
        let sec = t.endSec - t.startSec
        guard sec > 0, t.km > 0.01 else { return "--" }
        let avg = t.km / (Double(sec) / 3600.0)
        return String(format: "%.1fKM/H", avg)
    }

    private func svcMaxText(_ t: CarAPI.HistoryTrip) -> String {
        guard t.topKph > 0.5 else { return "--" }
        return String(format: "%.0fKM/H", t.topKph)
    }

    private func tripKmText(_ t: TrackStore.Trip) -> String {
        // 2.45：恢复 A 轨迹累加里程（有数字，不再全「—」）。
        // 这是 GPS 轨迹长度估算值，会和车机里程表有 ±10~30% 漂移，
        // 所以用「轨迹」图标 + 弱化语义，不与里程表口径混淆。
        guard t.km > 0.01 else { return "—" }
        return String(format: "%.1fKM", t.km)
    }

    /// 日期页签上的「当天里程」。里程统一看 B 账号（菱菱邦）里程表：
    ///  · 昨天 → 直接用 B 的「昨日里程」（`/car/yesterday/mileage`，最准）；
    ///  · 更早 → 用「当天总里程快照 − 前一天快照」差值还原当天行驶里程；
    ///  · 快照还没积累到（今天起才建档）→ 显示「—」。
    private func dayKmText(_ d: TrackStore.Day) -> String {
        let cal = Calendar.current
        let yesterday = cal.date(byAdding: .day, value: -1, to: Date()) ?? Date()
        let yesterdayKey = TrackStore.key(yesterday)

        // 昨天：直接读 B 的昨日里程
        if d.key == yesterdayKey {
            let trip = llb.yesterdayTrip.trimmingCharacters(in: .whitespacesAndNewlines)
            if let n = Double(trip), n > 0 {
                return String(format: "%.0fKM", n)
            }
            // 昨日里程接口没返回（B 未登录/无数据）→ 退回快照差值
        }

        // 其余天（含昨天兜底）：快照差值 = 当天总里程 − 前一天总里程
        guard let curDate = Self.dayKeyDate(d.key) else { return "—" }
        let curDay = Diary.ymd(curDate)
        let prevDay = Diary.ymd(cal.date(byAdding: .day, value: -1, to: curDate) ?? curDate)
        guard let curOdo = Store.shared.mileageOdo(onDay: curDay),
              let prevOdo = Store.shared.mileageOdo(onDay: prevDay) else { return "—" }
        let km = curOdo - prevOdo
        // 总里程表不会倒退；出现负值（换车/重置）就当作无数据
        guard km >= 0 else { return "—" }
        return String(format: "%.0fKM", km)
    }

    /// "yyyyMMdd" → Date；解析失败返回 nil。
    private static func dayKeyDate(_ key: String) -> Date? {
        guard key.count == 8 else { return nil }
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd"
        f.locale = Locale(identifier: "en_US_POSIX")
        return f.date(from: key)
    }

    private func tripDurText(_ t: TrackStore.Trip) -> String {
        // 原版「行驶时长」＝点火到熄火的完整时间（含等红灯停车），
        // 所以优先用首末时间差；老数据没有时间戳再退回移动时长。
        var sec: Int64 = 0
        if t.startAt > 0, t.endAt > t.startAt {
            sec = (t.endAt - t.startAt) / 1000
        } else if t.movingSec > 0 {
            sec = t.movingSec
        } else {
            return "--"
        }
        return String(sec / 60) + "分" + String(sec % 60) + "秒"
    }

    private func tripAvgText(_ t: TrackStore.Trip) -> String {
        guard t.avgKph > 0.05 else { return "--" }
        return String(format: "%.1fKM/H", t.avgKph)
    }

    private func tripMaxText(_ t: TrackStore.Trip) -> String {
        guard t.maxKph > 0.5 else { return "--" }
        return String(format: "%.0fKM/H", t.maxKph)
    }

    private var curIdx: Int {
        if raw.isEmpty { return 0 }
        return min(max(0, Int(idx)), raw.count - 1)
    }

    private var curPt: TrackStore.Pt? {
        if raw.isEmpty { return nil }
        return raw[curIdx]
    }

    private var curCoord: CLLocationCoordinate2D? {
        if pts.isEmpty { return nil }
        return pts[min(max(0, Int(idx)), pts.count - 1)]
    }

    private var kphText: String {
        return String(format: "%.0f KM/H", curPt?.kph ?? 0)
    }

    // MARK: 点开 / 返回

    /// 点开某条行程：把回放用的 raw/pts 换成这一段的点，镜头框进这一段。
    private func openTrip(_ i: Int) {
        guard i >= 0, i < trips.count else { return }
        let t = trips[i]
        opened = i
        stopTimer()
        playing = false
        idx = 0
        raw = t.pts
        var out: [CLLocationCoordinate2D] = []
        out.reserveCapacity(t.pts.count)
        for p in t.pts {
            out.append(MapGeo.display(lat: p.lat, lng: p.lng))
        }
        pts = out
    }

    /// 2.47：点开一条服务端行程。回放画线用的还是当天的原始点（901011 那份），
    /// 但只框进这条行程的时间窗内（点火 ~ 熄火）的那些点，让小车沿这条跑。
    private func openSvcTrip(_ i: Int) {
        guard i >= 0, i < svcTrips.count else { return }
        let t = svcTrips[i]
        opened = i
        stopTimer()
        playing = false
        idx = 0

        // 用这条行程的时间窗（秒）从当天原始点里筛出属于这段的点。
        let startMs = t.startSec * 1000
        let endMs = t.endSec * 1000
        let dayPts = raw  // 已经是当天全部点（loadDay 里填的）
        var seg: [TrackStore.Pt] = []
        for p in dayPts {
            if p.ts >= startMs - 1000 && p.ts <= endMs + 1000 {
                seg.append(p)
            }
        }
        // 时间窗内没点到（可能没同步当天原始点）→ 退回用起止两点连一条线，
        // 至少能让用户看到这段的起止位置，而不是空白。
        if seg.count < 2 {
            var p0 = TrackStore.Pt(lat: t.startLat, lng: t.startLng,
                                   ts: startMs, kph: 0, volt: 0)
            var p1 = TrackStore.Pt(lat: t.endLat, lng: t.endLng,
                                   ts: endMs, kph: t.topKph, volt: 0)
            if t.startLat == 0 || t.startLng == 0 { p0 = p1 }
            if t.endLat == 0 || t.endLng == 0 { p1 = p0 }
            seg = [p0, p1]
        }
        raw = seg
        var out: [CLLocationCoordinate2D] = []
        out.reserveCapacity(seg.count)
        for p in seg {
            out.append(MapGeo.display(lat: p.lat, lng: p.lng))
        }
        pts = out
    }

    private func closeTrip() {
        opened = nil
        stopTimer()
        playing = false
        // 回到列表后，把地图模式用的整段线恢复成当天全部点。
        // 注意：这里不重新拉服务端行程（svcTrips 还在），只把回放用的
        // raw/pts 从「这一段」恢复成「当天全部」。
        guard let d = cur else { return }
        raw = TrackStore.shared.points(day: d.key)
        var out: [CLLocationCoordinate2D] = []
        out.reserveCapacity(raw.count)
        for p in raw {
            out.append(MapGeo.display(lat: p.lat, lng: p.lng))
        }
        pts = out
    }

    private func tripTitle(_ i: Int) -> String {
        // 2.47：优先服务端行程；回退到本地切条
        if i >= 0, i < svcTrips.count {
            return "第\(i + 1)段 " + mpStamp(svcTrips[i].startSec * 1000)
        }
        guard i >= 0, i < trips.count else { return "行程回放" }
        return "第\(i + 1)段 " + mpStamp(trips[i].startAt)
    }

    private func load() {
        days = TrackStore.shared.days()
        sel = 0
        if !days.isEmpty { loadDay() }
    }

    /// 换一天：切出当天的行程列表，同时准备地图模式用的整段线。
    private func loadDay() {
        stopTimer()
        playing = false
        idx = 0
        opened = nil
        guard let d = cur else {
            raw = []
            pts = []
            trips = []
            svcTrips = []
            svcLoaded = false
            return
        }
        trips = TrackStore.shared.trips(day: d.key)
        // 地图模式：整天的点还是连成一条线（多趟也能一次框进屏幕）。
        raw = TrackStore.shared.points(day: d.key)
        var out: [CLLocationCoordinate2D] = []
        out.reserveCapacity(raw.count)
        for p in raw {
            out.append(MapGeo.display(lat: p.lat, lng: p.lng))
        }
        pts = out
        // 逆地理：每条行程的起止都去解析一遍（key 带行程序号）。
        for (i, t) in trips.enumerated() {
            if let a = t.pts.first { askPlace(d.key + "-t" + String(i), 0, a.lat, a.lng) }
            if let b = t.pts.last { askPlace(d.key + "-t" + String(i), 1, b.lat, b.lng) }
        }
        // 2.47：拉服务端真行程（901010）—— 列表里那一条条和原版对齐的关键。
        svcTrips = []
        svcLoaded = false
        e.syncHistoryTrips(dayKey: d.key) { rows in
            self.svcTrips = rows
            self.svcLoaded = true
        }
        e.log("▶ 历史轨迹 " + d.key + " 共 " + String(trips.count) + " 段 / "
              + String(raw.count) + " 点")
    }

    /// 逆地理。原版这两行是「省市区街道 + 门牌 + [POI 名 距离]」。
    ///
    /// 1.43：地址照旧用 CLGeocoder 反查，后面那截 `[金明花园小区 75M]`
    /// 改用 MapKit 的 POI 检索（MKLocalPointsOfInterestRequest，iOS 14 起就有）
    /// 在 200 米内取最近的一个地标 + 直线距离，格式和原版对齐。
    /// 找不到地标就只显示地址，不编。
    private func askPlace(_ dayKey: String, _ tag: Int, _ lat: Double, _ lng: Double) {
        let key = dayKey + "-" + String(tag)
        if places[key] != nil { return }
        if lat == 0 || lng == 0 { return }
        let coord = CLLocationCoordinate2D(latitude: lat, longitude: lng)
        let loc = CLLocation(latitude: lat, longitude: lng)

        CLGeocoder().reverseGeocodeLocation(loc) { marks, _ in
            var s = ""
            if let m = marks?.first {
                let parts: [String?] = [m.administrativeArea, m.locality,
                                        m.subLocality, m.thoroughfare, m.subThoroughfare]
                for p in parts {
                    if let x = p, !x.isEmpty { s += x }
                }
            }
            // 地址到手后再补地标距离 —— 两个异步串起来，最后一次性写进 places
            self.nearestPOI(coord) { name, meters in
                var out = s
                if let n = name, let d = meters {
                    // 地址里已经带了同名地标就不重复加
                    if out.range(of: n) == nil {
                        out += "[" + n + " " + Self.distText(d) + "]"
                    }
                }
                if out.isEmpty { return }
                DispatchQueue.main.async {
                    self.places[key] = out
                }
            }
        }
    }

    /// 半径 200 米内最近的地标。取不到就回 (nil, nil)。
    private func nearestPOI(_ c: CLLocationCoordinate2D,
                            done: @escaping (String?, Double?) -> Void) {
        let req = MKLocalPointsOfInterestRequest(center: c, radius: 200)
        MKLocalSearch(request: req).start { resp, _ in
            guard let items = resp?.mapItems, !items.isEmpty else {
                done(nil, nil)
                return
            }
            let here = CLLocation(latitude: c.latitude, longitude: c.longitude)
            var bestName: String? = nil
            var bestDist: Double = .greatestFiniteMagnitude
            for it in items {
                guard let n = it.name, !n.isEmpty else { continue }
                let d = here.distance(from: it.placemark.location ?? here)
                if d < bestDist {
                    bestDist = d
                    bestName = n
                }
            }
            if bestName == nil {
                done(nil, nil)
            } else {
                done(bestName, bestDist)
            }
        }
    }

    /// 距离文案：<1 公里用 M，≥1 公里用 KM —— 和原版那截一致。
    private static func distText(_ m: Double) -> String {
        if m >= 1000 {
            return String(format: "%.1fKM", m / 1000.0)
        }
        return String(Int(m.rounded())) + "M"
    }

    // MARK: 回放

    private func togglePlay() {
        if playing {
            stopTimer()
            return
        }
        guard raw.count >= 2 else { return }
        if Int(idx) >= raw.count - 1 { idx = 0 }
        playing = true
        timer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
            DispatchQueue.main.async {
                if Int(self.idx) >= self.raw.count - 1 {
                    self.stopTimer()
                    return
                }
                self.idx = self.idx + 1
            }
        }
    }

    private func stopTimer() {
        playing = false
        if let t = timer {
            t.invalidate()
            timer = nil
        }
    }
}

// MARK: - 4. GPS 功能设置页

/// 原版这一页就三行开关加两个按钮。三个开关对应的车机字段在安卓包里能查到
/// （config.devcfg.privacy、parseVstStatus 里的 gps_opn / gps_cls），但写入走哪条
/// 指令码没找到实证 —— 原版这一页的动作是**服务端下发的界面配置**驱动的
/// （`_vcfg.node("save")` → `steps`），码在服务端，包里和协议里都没有。
/// 所以这一版：
///   · 「电子围栏」这一行是真生效的：它管着 App 每 60 秒那一轮越界判定；
///   · 「GPS开关」「隐私模式」记在本机，保存时如实告诉用户没写进车机；
///   · 「查询」真去问一次车机（203100），把结果回显。
/// 宁可少发，也不能瞎发一条配置指令把车机参数改坏。
struct GpsSetPage: View {

    @EnvironmentObject var e: AutoEngine

    var onBack: () -> Void

    @State private var gpsOn = Store.shared.flag("dev_gps_on", true)
    // 1.43 订正：这里以前存的是 "dev_fence_on"，而引擎读的是 StoreKey.fenceOn
    // （"fence_on"）—— 两个键名不同，所以这个开关之前存了也**从来没生效过**。
    // 现在统一走 Store.shared.fenceOn，保存即生效。
    @State private var fenceOn = Store.shared.fenceOn
    @State private var privacy = Store.shared.flag("dev_privacy", false)
    @State private var hint = ""
    @State private var busy = false

    var body: some View {
        VStack(spacing: 0) {
            PageTopBar(title: "GPS功能设置", onBack: onBack)

            VStack(spacing: 1) {
                switchRow("GPS开关", $gpsOn)
                switchRow("电子围栏", $fenceOn)
                switchRow("隐私模式", $privacy)
            }
            .background(UI.line)
            .padding(.top, 10)

            HStack(spacing: 56) {
                blueBtn("查询") { query() }
                blueBtn("保存") { save() }
            }
            .padding(.top, 28)

            if !hint.isEmpty {
                Text(hint)
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 24)
                    .padding(.top, 16)
            }

            Spacer(minLength: 0)
        }
        .background(UI.bg)
    }

    private func switchRow(_ label: String, _ bind: Binding<Bool>) -> some View {
        HStack(spacing: 10) {
            Text(label)
                .font(.system(size: 15))
                .foregroundColor(UI.text)
            Spacer(minLength: 0)
            Toggle("", isOn: bind)
                .labelsHidden()
                .toggleStyle(SwitchToggleStyle(tint: UI.accent))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(UI.card)
    }

    private func blueBtn(_ title: String, _ act: @escaping () -> Void) -> some View {
        Button {
            act()
        } label: {
            Text(title)
                .font(.system(size: 16))
                .foregroundColor(.white)
                .frame(width: 108, height: 42)
                .background(busy ? UI.dim : UI.accent)
                .cornerRadius(6)
                .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    private func query() {
        if busy { return }
        busy = true
        hint = "正在问车机…"
        e.refreshStatus { c in
            self.busy = false
            guard let c = c else {
                self.hint = "没查到。车机可能没在线，稍后再试。"
                return
            }
            var s = "已查到：最后定位 " + mpStamp(c.reportedAt)
            if !c.volt.isEmpty { s += " · 电压 " + c.volt + "V" }
            if !c.temp.isEmpty { s += " · " + c.temp + "°" }
            self.hint = s
            self.e.log("▶ GPS功能设置：查询成功")
        }
    }

    private func save() {
        Store.shared.putFlag("dev_gps_on", gpsOn)
        Store.shared.putFlag("dev_privacy", privacy)
        // 电子围栏这一行是**真的有用**的：它管着 App 每 60 秒那一轮越界判定。
        Store.shared.fenceOn = fenceOn
        e.fenceEnabled = fenceOn

        var lines: [String] = []
        lines.append("电子围栏：" + (fenceOn ? "已生效（App 在前台时每 60 秒判一次）"
                                             : "已关闭，不再判越界"))
        if gpsOn {
            lines.append("GPS 开关：记在本机（开），没能写进车机")
        } else {
            lines.append("GPS 开关：记在本机（关），没能写进车机")
        }
        lines.append("隐私模式：同上，只能本机记录")
        lines.append("这两项属于车机固件参数（config.devcfg.privacy 一类），"
                     + "原版的写入指令在服务端下发的界面配置里，包里读不出来；"
                     + "硬发可能改坏车机参数，所以没发。")
        hint = lines.joined(separator: "\n")
        e.log("▶ GPS功能设置：保存 GPS=" + String(gpsOn)
              + " 围栏=" + String(fenceOn) + " 隐私=" + String(privacy))
    }
}


// ==========================================================================
//  SXKC/UI/DiagView.swift  ——  诊断页
// ==========================================================================

struct DiagView: View {
    @EnvironmentObject var e: AutoEngine
    @Environment(\.presentationMode) var presentation

    @State private var hexInput = ""
    @State private var calibrating = false
    @State private var calLeft = 0
    @State private var calSamples: [Int] = []
    @State private var calTimer: Timer?

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 14) {
                    scanCard
                    deviceCard
                    linkCard
                    quickCard
                    calibCard
                    diagConsole
                }
                .padding(16)
                .padding(.bottom, 24)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("蓝牙诊断")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("关闭") {
                        calTimer?.invalidate()
                        presentation.wrappedValue.dismiss()
                    }
                    .foregroundColor(UI.accent)
                }
            }
        }
        .navigationViewStyle(.stack)
        .onAppear { e.startDiagScan() }
        .onDisappear {
            calTimer?.invalidate()
            e.stopDiagScan()
        }
    }

    // MARK: 扫描

    private var scanCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                SectionTitle(text: "扫描")
                HStack(spacing: 10) {
                    GhostButton(title: e.diagScanning ? "正在扫描…" : "全量扫描",
                                color: UI.accent) {
                        e.startDiagScan()
                    }
                    GhostButton(title: "停止", color: UI.dim) {
                        e.stopDiagScan()
                    }
                }
                Text("iOS 拿不到 MAC 地址，只能看到系统分配的 UUID。带 FFE0 标记的就是本车。")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .lineSpacing(3)
            }
        }
    }

    // MARK: 设备列表

    private var deviceCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    SectionTitle(text: "设备 \(e.diagDevices.count)")
                    Spacer()
                    Text("按信号排序").font(.system(size: 11)).foregroundColor(UI.dim)
                }
                if e.diagDevices.isEmpty {
                    Text("还没有扫到设备")
                        .font(.system(size: 12))
                        .foregroundColor(UI.dim)
                }
                ForEach(e.diagDevices) { d in
                    Button {
                        e.connectDiag(d)
                    } label: {
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(d.name.isEmpty ? "未命名" : d.name)
                                        .font(.system(size: 14, weight: .semibold))
                                        .foregroundColor(UI.text)
                                    if d.hasCarSvc {
                                        Text("FFE0")
                                            .font(.system(size: 10, weight: .bold))
                                            .foregroundColor(.white)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 2)
                                            .background(Capsule().fill(UI.ok))
                                    }
                                }
                                Text(d.id.uuidString)
                                    .font(.system(size: 9, design: .monospaced))
                                    .foregroundColor(UI.dim)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Text("\(d.rssi)")
                                .font(.system(size: 13, weight: .semibold, design: .monospaced))
                                .foregroundColor(d.rssi > -75 ? UI.ok : UI.dim)
                        }
                        .padding(.vertical, 8)
                        .contentShape(Rectangle())
                    }
                }
            }
        }
    }

    // MARK: 连接与 GATT

    private var linkCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                SectionTitle(text: "连接")
                HStack(spacing: 14) {
                    badge(e.connected ? "已连接" : "未连接", e.connected ? UI.ok : UI.dim)
                    badge("RSSI \(e.rssi)", e.rssi > -120 ? UI.text : UI.dim)
                    badge(batteryText, UI.dim)
                }
                if e.connected {
                    GhostButton(title: "断开连接", color: UI.bad) {
                        e.ble.disconnect()
                    }
                }
                if !e.diagServices.isEmpty {
                    Divider().background(UI.line)
                    SectionTitle(text: "服务 \(e.diagServices.count)")
                    ForEach(e.diagServices, id: \.self) { s in
                        Text("  \(s)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(s.uppercased().contains("FFE0") ? UI.ok : UI.dim)
                    }
                }
            }
        }
    }

    private var batteryText: String {
        let b = e.ble.batteryLevel
        return b >= 0 ? "电池 \(b)%" : "电池 --"
    }

    private func badge(_ t: String, _ c: Color) -> some View {
        Text(t)
            .font(.system(size: 12, weight: .semibold))
            .foregroundColor(c)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Capsule().fill(UI.cardHi))
    }

    // MARK: 快捷指令

    private var quickCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                SectionTitle(text: "快捷帧")
                Text("握手会在连上后自动完成；下面两个按钮直接下发控制帧（自动派生 btrand）。")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .lineSpacing(3)

                HStack(spacing: 10) {
                    GhostButton(title: "开锁帧", color: UI.accent) { e.diagControl(unlock: true) }
                    GhostButton(title: "锁车帧", color: UI.warn) { e.diagControl(unlock: false) }
                }

                HStack(spacing: 8) {
                    TextField("HEX，如 FF12…", text: $hexInput)
                        .font(.system(size: 12, design: .monospaced))
                        .autocapitalization(.allCharacters)
                        .disableAutocorrection(true)
                        .padding(10)
                        .background(RoundedRectangle(cornerRadius: 8).fill(UI.cardHi))
                        .foregroundColor(UI.text)
                    Button("发送") {
                        e.sendHex(hexInput)
                    }
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(RoundedRectangle(cornerRadius: 8).fill(UI.accent))
                }
            }
        }
    }

    // MARK: 距离标定

    private var calibCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                SectionTitle(text: "距离标定")
                Text("站在车前 1 米处点开始，保持不动，30 秒后看记录的平均值。用它来定「开锁信号门限」。")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .lineSpacing(3)

                if calibrating {
                    Text("采样中… 剩余 \(calLeft)s　当前 \(e.rssi)dBm　样本 \(calSamples.count)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(UI.accent)
                    GhostButton(title: "停止", color: UI.bad) { stopCalib() }
                } else {
                    GhostButton(title: "开始 30 秒标定", color: UI.accent) { startCalib() }
                }

                if !calSamples.isEmpty {
                    Text(summary())
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(UI.text)
                }
            }
        }
    }

    private func startCalib() {
        guard e.connected else {
            e.log("✗ 先连上车机再标定")
            return
        }
        calibrating = true
        calLeft = 30
        calSamples = []
        calTimer?.invalidate()
        calTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { t in
            e.ble.readRssi(force: true)
            calSamples.append(e.rssi)
            calLeft -= 1
            if calLeft <= 0 {
                t.invalidate()
                calibrating = false
                e.log("标定完成：" + summary())
            }
        }
    }

    private func stopCalib() {
        calTimer?.invalidate()
        calibrating = false
        e.log("标定中止：" + summary())
    }

    private func summary() -> String {
        let valid = calSamples.filter { $0 < 0 && $0 > -120 }
        guard !valid.isEmpty else { return "样本无效" }
        let avg = valid.reduce(0, +) / valid.count
        let lo = valid.min() ?? 0
        let hi = valid.max() ?? 0
        return "平均 \(avg)dBm　最低 \(lo)　最高 \(hi)　样本 \(valid.count)"
    }

    // MARK: 日志

    private var diagConsole: some View {
        Card {
            VStack(alignment: .leading, spacing: 8) {
                SectionTitle(text: "日志")
                HStack(spacing: 8) {
                    GhostButton(title: "后台日志", color: UI.accent) {
                        e.readRunLog()
                    }
                    GhostButton(title: "复制", color: UI.dim) {
                        UIPasteboard.general.string = e.logs.joined(separator: "\n")
                        e.log("· 已复制 \(e.logs.count) 行到剪贴板")
                    }
                    GhostButton(title: "清空", color: UI.dim) {
                        e.clearLog()
                    }
                }
                Text("「清空」只清界面；App 被系统回收后，只有落盘那份还能找回。")
                    .font(.system(size: 10))
                    .foregroundColor(UI.dim)
                Button {
                    e.clearRunLog()
                } label: {
                    Text("删除落盘日志文件")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(UI.bad)
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(e.logs.enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(UI.text.opacity(0.8))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .frame(height: 200)
            }
        }
    }
}


// ==========================================================================
//  SXKC/UI/DiaryView.swift  ——  使用日记页
// ==========================================================================

/// 1.67：使用日记页。
///
/// 把落盘运行日志整理成「关键事件 + 原始日志」，一键复制或分享成 txt 给 AI 分析。
/// 入口：设置 → 更多 → 使用日记与运行日志。
struct DiaryView: View {
    @EnvironmentObject var e: AutoEngine
    /// 2.02：嵌在「使用日记与运行日志」合并页里时为 true（不再单独改导航标题）
    var embedded: Bool = false

    /// 1 = 今天 / 7 / 30 / 0 = 全部（1.68 起默认全部，长期记录不限时间）
    @State private var span = 0
    /// false = 只看关键事件，true = 全部原始日志
    @State private var showAll = false
    @State private var days: [Diary.Day] = []
    @State private var total = 0
    @State private var eventTotal = 0
    @State private var rawCount = 0
    @State private var lastDay = ""
    @State private var toast = ""
    @State private var toastIsError = false
    @State private var toastSeq = 0
    @State private var shareFile: DiaryShareFile? = nil

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                introBlock
                actionBlock
                filterBlock
                listBlock
                footerNote
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 30)
        }
        .background(UI.bg.ignoresSafeArea())
        .navigationTitle(embedded ? "使用日记与运行日志" : "使用日记")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { reload() }
        .onChange(of: span) { _ in reload() }
        .onChange(of: showAll) { _ in reload() }
        .sheet(item: $shareFile) { f in
            DiaryShareSheet(url: f.url)
        }
    }

    // MARK: 数据

    private func reload() {
        let all = Diary.parse(RunLog.shared.readAll())
        rawCount = all.count
        lastDay = all.last?.day ?? ""
        let ev = Diary.days(from: all, eventsOnly: true, recentDays: span)
        eventTotal = ev.reduce(0) { $0 + $1.entries.count }
        days = Diary.days(from: all, eventsOnly: !showAll, recentDays: span)
        total = days.reduce(0) { $0 + $1.entries.count }
    }

    // MARK: 说明

    private var introBlock: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text("自动收集")
                .font(.system(size: 11, weight: .semibold))
                .tracking(1.1)
                .foregroundColor(UI.dim)
            Text("每次开锁、锁车、启动、刷新、车门与连接的变化都会记在这里，按月归档、长期保留，不设时间上限。要分析时点「复制分析包」，到微信粘贴发给 AI 就行；也可以「分享」成 txt 文件。")
                .font(.system(size: 13))
                .foregroundColor(UI.text.opacity(0.86))
                .lineSpacing(4)
            HStack(alignment: .top, spacing: 6) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(UI.dim)
                    .padding(.top, 1)
                Text("只保存在本机，点复制或分享才会离开手机；分析包含车辆位置与运行日志，不含密码。")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .lineSpacing(2)
            }
        }
        .padding(.top, 14)
        .padding(.horizontal, 2)
    }

    // MARK: 操作

    private var actionBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                BigButton(title: "复制分析包", icon: "doc.on.doc") {
                    copyReport()
                }
                BigButton(title: "分享 / 存文件", icon: "square.and.arrow.up", kind: .neutral) {
                    shareReport()
                }
            }
            if !toast.isEmpty {
                HStack(alignment: .top, spacing: 5) {
                    Image(systemName: toastIsError ? "exclamationmark.circle.fill" : "checkmark.circle.fill")
                        .font(.system(size: 12, weight: .semibold))
                    Text(toast)
                        .font(.system(size: 12, weight: .medium))
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .foregroundColor(toastIsError ? UI.warn : UI.ok)
            } else {
                Text("包含：版本 / 手机 / 车况快照 / 设置 / \(Diary.spanTitle(span))关键事件 \(eventTotal) 条 / 原始日志最近 \(min(rawCount, 200)) 行（落盘共 \(rawCount) 行，长期保留）")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .lineSpacing(2)
            }
        }
        .padding(.top, 18)
    }

    private func copyReport() {
        let text = e.diaryReport(span: span)
        UIPasteboard.general.string = text
        Haptic.ok()
        showToast("已复制 \(text.count) 字，去微信粘贴给 AI 分析就行", bad: false)
    }

    private func shareReport() {
        let text = e.diaryReport(span: span)
        guard let url = Diary.writeTemp(text) else {
            Haptic.fail()
            showToast("生成文件失败，先点「复制分析包」", bad: true)
            return
        }
        Haptic.tap()
        shareFile = DiaryShareFile(url: url)
    }

    private func showToast(_ s: String, bad: Bool) {
        toast = s
        toastIsError = bad
        toastSeq += 1
        let seq = toastSeq
        DispatchQueue.main.asyncAfter(deadline: .now() + 3.2) {
            if toastSeq == seq { toast = "" }
        }
    }

    // MARK: 筛选

    private var filterBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionTitle(text: "范围")
                .padding(.leading, 2)
            Picker("", selection: $span) {
                Text("今天").tag(1)
                Text("近 7 天").tag(7)
                Text("近 30 天").tag(30)
                Text("全部").tag(0)
            }
            .pickerStyle(SegmentedPickerStyle())

            Picker("", selection: Binding(
                get: { showAll ? 1 : 0 },
                set: { showAll = ($0 == 1) }
            )) {
                Text("关键事件").tag(0)
                Text("全部日志").tag(1)
            }
            .pickerStyle(SegmentedPickerStyle())

            Text("共 \(total) 条 · 落盘日志 \(rawCount) 行（长期保留）" + (lastDay.isEmpty ? "" : " · 最近记录 \(Diary.dayTitle(lastDay))"))
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
                .padding(.leading, 2)
        }
        .padding(.top, 24)
    }

    // MARK: 列表

    private var listBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionTitle(text: showAll ? "全部日志" : "关键事件")
                .padding(.top, 24)
                .padding(.bottom, 8)
                .padding(.leading, 2)
            if days.isEmpty {
                emptyBlock
            } else {
                // 1.68：全部范围可能积累几个月，界面最多展开最近 31 天，避免一次性渲染几千行；
                // 复制 / 分享的分析包里仍然是全部记录。
                Card(padding: 14) {
                    VStack(alignment: .leading, spacing: 0) {
                        if days.count > 31 {
                            Text("界面只展开最近 31 天，前面还有 \(days.count - 31) 天；复制 / 分享的分析包包含全部记录")
                                .font(.system(size: 10.5))
                                .foregroundColor(UI.dim)
                                .padding(.bottom, 6)
                        }
                        ForEach(Array(days.prefix(31))) { d in
                            dayBlock(d)
                        }
                    }
                }
            }
        }
    }

    private var emptyBlock: some View {
        VStack(spacing: 6) {
            Text(span == 1 ? "今天还没有记录" : "这段时间还没有记录")
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(UI.text)
            Text(lastDay.isEmpty ? "打开自动模式用一用，事件会自动收进来"
                  : "最近一次记录在 \(lastDay)，可以切到「全部」看看")
                .font(.system(size: 11.5))
                .foregroundColor(UI.dim)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 26)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous).fill(UI.card)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous).stroke(UI.line, lineWidth: 1)
        )
    }

    private func dayBlock(_ d: Diary.Day) -> some View {
        let cap = 160
        let lines = Array(d.entries.suffix(cap))
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Text(Diary.dayTitle(d.day))
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(UI.text)
                Spacer(minLength: 0)
                Text("\(d.entries.count) 条")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
            }
            .padding(.top, 6)
            .padding(.bottom, 4)
            if d.entries.count > cap {
                Text("只显示最后 \(cap) 条，前面还有 \(d.entries.count - cap) 条")
                    .font(.system(size: 10))
                    .foregroundColor(UI.dim)
                    .padding(.bottom, 4)
            }
            ForEach(lines) { en in
                HStack(alignment: .top, spacing: 8) {
                    Text(en.time)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(UI.dim)
                    Text(en.text)
                        .font(.system(size: 11.5))
                        .foregroundColor(lineColor(en.text))
                        .lineSpacing(2)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(.vertical, 2)
            }
        }
    }

    private func lineColor(_ s: String) -> Color {
        if s.contains("✗") { return UI.bad }
        if s.contains("✓") { return UI.ok }
        if s.contains("⚠") { return UI.warn }
        if s.contains("▶") || s.contains("◇") { return UI.accent }
        return UI.text.opacity(0.82)
    }

    private var footerNote: some View {
        Text("日记自动从长期运行日志整理，按月保存在本机、不设时间上限，不额外耗电、不联网。每次操作车辆或修改设置后重新进入本页就能看到新记录；只有「诊断 → 删除落盘日志文件」才会清空落盘记录（本页的日记和运行日志会一起清空）。")
            .font(.system(size: 11))
            .foregroundColor(UI.dim)
            .lineSpacing(2)
            .padding(.top, 14)
            .padding(.horizontal, 2)
    }
}

/// 2.02：使用日记 + 运行日志合并页。
///
/// 两者本来就是同一份落盘日志的两种视图（日记是整理后的关键事件，运行日志是原始行），
/// 之前设置里占两行入口，现在合成一页，顶部用分段切换。
struct DiaryLogsView: View {
    @EnvironmentObject var e: AutoEngine
    @State private var tab = 0

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $tab) {
                Text("使用日记").tag(0)
                Text("运行日志").tag(1)
            }
            .pickerStyle(SegmentedPickerStyle())
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 6)

            if tab == 0 {
                DiaryView(embedded: true)
            } else {
                LogSettingsView(embedded: true)
            }
        }
        .background(UI.bg.ignoresSafeArea())
        .navigationTitle("使用日记与运行日志")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// 分享面板的文件载体（保证每次生成新 URL 时 sheet 能重新弹出）
struct DiaryShareFile: Identifiable {
    let url: URL
    var id: String { return url.absoluteString }
}

/// 系统分享面板：存到「文件」、发微信、发邮件都走它。
struct DiaryShareSheet: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> UIActivityViewController {
        return UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}


// ==========================================================================
//  SXKC/UI/EnergyView.swift  ——  能耗统计页
// ==========================================================================

/// 2.33：能耗统计页。2.34 起新增充电费用（手动填写）与周/月/年汇总。
///
/// 展示每日能耗（行驶里程 / 耗电 / 充电度数 / 充电费用 / 百公里电耗），支持历史多日。
/// 数据来源：
/// - 里程：总里程增量（LLBStatus.mileage）
/// - 耗电：剩余电量度数降幅（LLBStatus.remainingEnergy）
/// - 充电度数：插枪时读数 − 拔枪/充满时读数（handleCharging 估算）
/// - 充电费用：手动填写累加（addChargedCost）
/// - 历史：永久保留在 UserDefaults（Store.energyHistory）
struct EnergyView: View {
    @EnvironmentObject var llb: LLBStore

    /// 手动填写费用弹层
    @State private var showCostInput = false
    /// 汇总区间：周 / 月 / 年 / 全部
    @State private var span: Span = .week
    /// 2.52：时段选择弹层（按钮点开选区间）
    @State private var showRangePicker = false
    /// 2.52：充电记录弹层（点「充电度数」卡片打开）
    @State private var showChargeRecords = false
    /// 2.48：自定义时段的起止时间（默认「本周」跨度，方便用户在此基础上微调）
    @State private var customStart = Calendar.current.date(byAdding: .day, value: -6, to: Date()) ?? Date()
    @State private var customEnd = Date()
    /// 2.53：清空能耗历史（只留今天）确认弹窗
    @State private var showClearEnergy = false
    /// 2.53：导出分享（写好的 CSV 临时文件 URL，非 nil 就弹分享面板）
    @State private var exportURL: URL? = nil
    /// 2.53：是否弹出分享面板（URL 不遵守 Identifiable，改用布尔驱动 sheet）
    @State private var showExport = false
    /// 2.53：无数据可导出的提示
    @State private var showNoExport = false
    /// 2.58：点「百公里电耗」格子切换成「怠速能耗」
    /// 2.64：三态循环 —— 0 百公里电耗 → 1 怠速能耗 → 2 驻车耗电 → 0……
    @State private var ecoMode = 0

    enum Span: String, CaseIterable, Identifiable {
        case week = "本周"
        case month = "本月"
        case year = "今年"
        case all = "全部"
        case custom = "自定义"
        var id: String { rawValue }
    }

    /// 历史记录（升序，含今日）
    private var history: [EnergyDay] {
        return llb.energyHistory
    }

    /// 今日记录（没有则返回空记录占位）
    private var today: EnergyDay? {
        let d = Diary.ymd(Date())
        return history.first { $0.day == d }
    }

    var body: some View {
        NavigationView {
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 0) {
                    todayBlock
                    Rectangle().fill(UI.line).frame(height: 1).padding(.vertical, 18)
                    summaryBlock
                    dataBlock
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 30)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("能耗统计")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(trailing:
                // 2.63：导航栏只留「关闭」，导出与清空历史沉到页尾的数据操作区
                Button("关闭") { pm.wrappedValue.dismiss() }
                    .font(.system(size: 14))
                    .foregroundColor(UI.accent)
            )
        }
        .navigationViewStyle(.stack)
        .sheet(isPresented: $showCostInput) {
            CostInputSheet(title: "填写充电费用",
                           placeholder: "本次充电花了多少钱（元）",
                           hint: "只记一笔费用（不产生充电记录）。如果这次充电已经有记录，请打开那条记录改费用，否则会重复累计。填错可再填一次负数金额扣减。",
                           okTitle: "记入") { value in
                if value != 0 {
                    llb.addChargedCost(value)
                }
            }
        }
        .sheet(isPresented: $showRangePicker) {
            RangePickerSheet(currentSpan: span,
                             start: customStart,
                             end: customEnd) { result in
                applyRange(result)
            }
        }
        .sheet(isPresented: $showChargeRecords) {
            ChargeRecordsSheet(llb: llb)
        }
        .alert(isPresented: $showClearEnergy) {
            Alert(
                title: Text("清空能耗历史？"),
                message: Text("会删除今天之前的所有能耗记录（里程/耗电/充电度数/费用），只保留今天。删除后不可恢复。"),
                primaryButton: .destructive(Text("清空")) {
                    llb.clearEnergyHistoryExceptToday()
                },
                secondaryButton: .cancel(Text("取消"))
            )
        }
        .sheet(isPresented: $showExport) {
            if let url = exportURL {
                DiaryShareSheet(url: url)
            }
        }
        .alert(isPresented: $showNoExport) {
            Alert(title: Text("没有可导出的数据"),
                  message: Text("目前还没有能耗记录、充电记录或车辆状态快照，先用车/充电后再导出。"),
                  dismissButton: .default(Text("好")))
        }
        .onAppear {
            // 2.53：打开能耗页先做跨天归零，避免「今天」显示昨天的残留累计
            llb.rolloverIfNeeded()
        }
    }

    /// 2.53：导出能耗 + 充电数据（CSV），写临时文件后弹系统分享面板
    private func doExport() {
        guard let csv = llb.exportEnergyCSV() else {
            showNoExport = true
            return
        }
        guard let url = Diary.writeTempCSV(csv) else {
            showNoExport = true
            return
        }
        exportURL = url
        showExport = true
    }

    @Environment(\.presentationMode) private var pm

    /// 2.52：应用时段选择弹层返回的结果
    private func applyRange(_ result: RangePickerResult) {
        switch result {
        case .span(let s):
            span = s
        case .custom(let start, let end):
            span = .custom
            customStart = start
            customEnd = end
        }
    }

    /// 2.52：短日期格式（MM-dd），用于自定义时段展示
    private func shortDate(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM-dd"
        return f.string(from: d)
    }

    // MARK: 今日

    private var todayBlock: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 6) {
                Text("今日")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(UI.text)
                Text(Diary.ymd(Date()))
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
                Spacer()
                Button(action: { showCostInput = true }) {
                    HStack(spacing: 4) {
                        Image(systemName: "yensign.circle.fill")
                            .font(.system(size: 14))
                        Text("记充电费")
                            .font(.system(size: 13, weight: .medium))
                    }
                    .foregroundColor(UI.accent)
                }
            }

            // 五格指标（2 行）
            HStack(spacing: 10) {
                energyCell(title: "行驶里程", value: todayKm, unit: "km", color: UI.accent)
                energyCell(title: "耗电", value: todayUsed, unit: "度", color: UI.warn)
            }
            HStack(spacing: 10) {
                energyCell(title: "充电", value: todayCharged, unit: "度", color: UI.ok)
                energyCell(title: "充电费用", value: todayCost, unit: "元", color: UI.orange)
            }
            HStack(spacing: 10) {
                // 2.58：百公里电耗 / 怠速能耗 共用一个格子，点一下切换
                // 2.64：三态循环 —— 百公里电耗 → 怠速能耗 → 驻车耗电
                Button(action: { ecoMode = (ecoMode + 1) % 3 }) {
                    energyCell(title: ecoTitle,
                               value: ecoValue,
                               unit: "度",
                               color: ecoMode == 0 ? UI.orange : UI.warn,
                               showsSwitch: true)
                }
                .buttonStyle(.plain)
                // 2.62：右侧格子跟着切换 —— 百公里电耗 ↔ 每公里花费；怠速能耗 ↔ 怠速花费；驻车耗电 ↔ 驻车花费
                energyCell(title: ecoCostTitle,
                           value: ecoCostValue,
                           unit: "元",
                           color: ecoMode == 0 ? UI.accent : UI.warn)
            }
        }
    }

    /// 2.50：车辆状态历史入口已挪到「设置 → 更多」，能耗统计页不再显示。

    private var todayKm: String {
        // 2.44：今日里程统一走 Store.todayMileageKm()（快照差值优先、增量兜底），
        // 和车辆信息页 / 历史轨迹页口径一致。
        let km = Store.shared.todayMileageKm()
        guard km > 0 else { return "—" }
        return String(format: "%.1f", km)
    }
    private var todayUsed: String {
        guard let t = today, t.usedKwh > 0 else { return "—" }
        return String(format: "%.2f", t.usedKwh)
    }
    private var todayCharged: String {
        guard let t = today, t.chargedKwh > 0 else { return "—" }
        return String(format: "%.2f", t.chargedKwh)
    }
    private var todayCost: String {
        guard let t = today, t.chargedCost > 0 else { return "—" }
        return String(format: "%.2f", t.chargedCost)
    }
    /// 2.64：左侧可切换格子的标题 / 数值（三态）
    private var ecoTitle: String {
        switch ecoMode {
        case 1: return "怠速能耗"
        case 2: return "驻车耗电"
        default: return "百公里电耗"
        }
    }
    private var ecoValue: String {
        switch ecoMode {
        case 1: return todayIdle
        case 2: return todayPark
        default: return todayPer100
        }
    }
    private var ecoCostTitle: String {
        switch ecoMode {
        case 1: return "怠速花费"
        case 2: return "驻车花费"
        default: return "每公里花费"
        }
    }
    private var ecoCostValue: String {
        switch ecoMode {
        case 1: return todayIdleCost
        case 2: return todayParkCost
        default: return todayPerKm
        }
    }

    private var todayPer100: String {
        guard let t = today, let p = t.per100km else { return "—" }
        return String(format: "%.1f", p)
    }
    /// 2.58：今日怠速能耗（度）—— READY 上电没动时耗掉的电，点格子切换显示。
    /// 2.64：只含上电怠速，熄火停放已挪到 todayPark。
    private var todayIdle: String {
        guard let t = today, t.idleKwh > 0 else { return "—" }
        return String(format: "%.2f", t.idleKwh)
    }
    /// 2.64：今日驻车耗电（度）—— 熄火停放（未上电）时的电量净变化。
    private var todayPark: String {
        guard let t = today, t.parkKwh > 0 else { return "—" }
        return String(format: "%.2f", t.parkKwh)
    }
    /// 每公里花费 = 百公里电耗 ÷ 100 × 平均电价。
    /// 2.54：平均电价由「全部充电记录累计费用 ÷ 累计充入度数」自动算出（真实电价），
    /// 不再用「当日费用 ÷ 里程」（那个公式语义错误，且当日费用是脏数据）。
    private var todayPerKm: String {
        guard let t = today, let per = t.per100km, let price = averagePricePerKwh else { return "—" }
        return String(format: "%.3f", per / 100 * price)
    }
    /// 2.62：今日怠速花费（元）= 今日怠速耗电 × 平均电价，和「怠速能耗」格子配对显示。
    private var todayIdleCost: String {
        guard let t = today, t.idleKwh > 0, let price = averagePricePerKwh else { return "—" }
        return String(format: "%.2f", t.idleKwh * price)
    }
    /// 2.64：今日驻车花费（元）= 今日驻车耗电 × 平均电价。
    private var todayParkCost: String {
        guard let t = today, t.parkKwh > 0, let price = averagePricePerKwh else { return "—" }
        return String(format: "%.2f", t.parkKwh * price)
    }

    /// 2.55：电价动态联动 —— 累计充电费用 ÷ 累计充入度数（真实电价）。
    /// 2.61：按实车数据定标 —— 20.7 度 ≈ 13.455 元（13.455 ÷ 20.7 = 0.65）。
    /// 2.65：只统计用户手动确认过费用的记录（costConfirmed）。程序按均价自动估价的记录
    /// 不再反过来拉均价，否则均价永远停在 0.65；没有任何确认记录时才用种子 0.65。
    private var averagePricePerKwh: Double? {
        let records = llb.chargeRecords.filter { $0.gainedKwh > 0 && $0.cost > 0 && $0.costConfirmed }
        let totalKwh = records.reduce(0) { $0 + $1.gainedKwh }
        let totalCost = records.reduce(0) { $0 + $1.cost }
        if totalKwh > 0 && totalCost > 0 {
            return totalCost / totalKwh
        }
        return 0.65  // 初始种子：13.455 元 / 20.7 度
    }

    private func energyCell(title: String, value: String, unit: String, color: Color, showsSwitch: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 4) {
                Text(title)
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
                Spacer()
                if showsSwitch {
                    // 2.58：提示这个格子可点击切换（百公里电耗 ⇄ 怠速能耗）
                    Image(systemName: "arrow.left.arrow.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(UI.dim)
                }
            }
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(value)
                    .font(.system(size: 24, weight: .semibold, design: .rounded))
                    .foregroundColor(value == "—" ? UI.dim : color)
                    .minimumScaleFactor(0.6)
                    .lineLimit(1)
                Text(unit)
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(UI.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(UI.line, lineWidth: 1)
        )
    }

    // MARK: 汇总（周 / 月 / 年）

    private var summaryBlock: some View {
        VStack(alignment: .leading, spacing: 12) {
            // 标题行 + 区间小按钮（点开弹时段选择层）
            HStack(spacing: 8) {
                Text("汇总")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(UI.text)
                Spacer()
                Button(action: { showRangePicker = true }) {
                    HStack(spacing: 4) {
                        Text(span.rawValue)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(UI.accent)
                        Image(systemName: "chevron.down")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(UI.accent)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(UI.accent.opacity(0.10))
                    .clipShape(Capsule())
                }
                .buttonStyle(.plain)
            }

            // 自定义时段：显示当前起止时间（点击可重新打开弹层调整）
            if span == .custom {
                Button(action: { showRangePicker = true }) {
                    HStack(spacing: 6) {
                        Image(systemName: "calendar")
                            .font(.system(size: 12))
                            .foregroundColor(UI.dim)
                        Text(shortDate(customStart) + "  ~  " + shortDate(customEnd))
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(UI.text)
                        Spacer()
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(UI.card)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(UI.line, lineWidth: 1))
                }
                .buttonStyle(.plain)
                // 2.67：说明自定义时段的口径，避免把费用为 0 误认为没充过电
                Text("按 10 分钟状态快照还原，不含充电费用")
                    .font(.system(size: 11))
                    .foregroundColor(UI.dim)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            let days = filteredDays
            let cost = days.reduce(0) { $0 + $1.chargedCost }
            let charged = days.reduce(0) { $0 + $1.chargedKwh }
            let used = days.reduce(0) { $0 + $1.usedKwh }
            let km = days.reduce(0) { $0 + $1.km }

            HStack(spacing: 10) {
                summaryCell(title: "充电费用", value: cost > 0 ? String(format: "%.2f", cost) : "—", unit: "元", color: UI.orange)
                // 充电度数：可点击，点开充电记录明细
                Button(action: { showChargeRecords = true }) {
                    summaryCellBody(title: "充电度数", value: charged > 0 ? String(format: "%.2f", charged) : "—", unit: "度", color: UI.ok, showsArrow: true)
                }
                .buttonStyle(.plain)
            }
            HStack(spacing: 10) {
                summaryCell(title: "行驶里程", value: km > 0 ? String(format: "%.1f", km) : "—", unit: "km", color: UI.accent)
                summaryCell(title: "耗电", value: used > 0 ? String(format: "%.2f", used) : "—", unit: "度", color: UI.warn)
            }
        }
    }

    private func summaryCell(title: String, value: String, unit: String, color: Color) -> some View {
        summaryCellBody(title: title, value: value, unit: unit, color: color, showsArrow: false)
    }

    /// 汇总卡片本体；showsArrow = true 时右上角加个小箭头，提示可点击。
    private func summaryCellBody(title: String, value: String, unit: String, color: Color, showsArrow: Bool) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 4) {
                Text(title)
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
                Spacer()
                if showsArrow {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(UI.dim)
                }
            }
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(value)
                    .font(.system(size: 22, weight: .semibold, design: .rounded))
                    .foregroundColor(value == "—" ? UI.dim : color)
                    .minimumScaleFactor(0.6)
                    .lineLimit(1)
                Text(unit)
                    .font(.system(size: 12))
                    .foregroundColor(UI.dim)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(UI.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(UI.line, lineWidth: 1)
        )
    }

    /// 2.63：页尾数据操作区 —— 导出与清空历史从导航栏沉到这里。
    /// 导出常驻（淡蓝底蓝字）；清空历史是破坏性操作，浅灰底红字、更沉一档，
    /// 且只有存在多天历史（history.count > 1）时才渲染，没有历史可清就不显示。
    private var dataBlock: some View {
        VStack(spacing: 10) {
            HStack(spacing: 10) {
                Button(action: {
                    Haptic.tap()
                    doExport()
                }) {
                    HStack(spacing: 6) {
                        Image(systemName: "square.and.arrow.up")
                            .font(.system(size: 13, weight: .semibold))
                        Text("导出 CSV")
                            .font(.system(size: 14, weight: .semibold))
                    }
                    .foregroundColor(UI.accent)
                    .frame(maxWidth: .infinity)
                    .frame(height: 42)
                    .background(
                        RoundedRectangle(cornerRadius: 13, style: .continuous)
                            .fill(UI.accent.opacity(0.08))
                    )
                }
                .buttonStyle(PressableStyle())

                if history.count > 1 {
                    Button(action: {
                        Haptic.tap()
                        showClearEnergy = true
                    }) {
                        Text("清空历史")
                            .font(.system(size: 14, weight: .medium))
                            .foregroundColor(UI.bad)
                            .frame(maxWidth: .infinity)
                            .frame(height: 42)
                            .background(
                                RoundedRectangle(cornerRadius: 13, style: .continuous)
                                    .fill(UI.cardHi)
                            )
                    }
                    .buttonStyle(PressableStyle())
                }
            }
            Text("导出包含每日能耗、充电记录、车辆快照与总里程")
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
                .frame(maxWidth: .infinity, alignment: .center)
        }
        .padding(.top, 22)
    }

    /// 按当前汇总区间筛出记录（含今日）。自定义时段走采样点还原。
    private var filteredDays: [EnergyDay] {
        let now = Date()
        let cal = Calendar(identifier: .gregorian)
        let todayKey = Diary.ymd(now)
        switch span {
        case .week:
            let wd = cal.component(.weekday, from: now)
            let offset = (wd + 5) % 7   // 周一 = 0
            // 精确到「本周一到今天」
            var start = now
            if let s = cal.date(byAdding: .day, value: -offset, to: now) {
                start = s
            }
            let startKey = Diary.ymd(start)
            return history.filter { $0.day >= startKey && $0.day <= todayKey }
        case .month:
            let comps = cal.dateComponents([.year, .month], from: now)
            let prefix = String(format: "%04d-%02d", comps.year ?? 2000, comps.month ?? 1)
            return history.filter { $0.day.hasPrefix(prefix) }
        case .year:
            let prefix = String(format: "%04d", cal.component(.year, from: now))
            return history.filter { $0.day.hasPrefix(prefix) }
        case .all:
            return history
        case .custom:
            // 2.48：用采样点还原 [起, 止] 时段，合成一条「虚拟 EnergyDay」
            return customRangeDays
        }
    }

    /// 2.48：自定义时段 —— 用小时级采样点还原该时段的里程 / 耗电 / 充电度数。
    /// 耗电 = 相邻采样点剩余度数下降之和；充电 = 上升之和；里程 = 首尾总里程差值。
    /// 充电费用无法从采样点还原（费用是手动填的），自定义时段费用恒为 0。
    /// 2.67：起始锚点最多只往前找 24 小时。采样点只在 App 轮询时才记录，区间开始前
    /// 最近的一条可能早好几天；直接拿它当锚点的话，中间那几天的耗电与里程会被
    /// 全算进本区间。超过 24 小时就不用锚点，从区间内第一条快照开始算。
    private var customRangeDays: [EnergyDay] {
        let samples = Store.shared.loadEnergySamples()
        let lo = Int64(customStart.timeIntervalSince1970)
        let hi = Int64(customEnd.timeIntervalSince1970)
        // 区间内 + 紧邻区间前且不超过 24 小时的一个点（作起始锚点）
        let inRange = samples.filter { $0.ts >= lo && $0.ts <= hi }
        let before = samples.last(where: { $0.ts < lo && lo - $0.ts <= 24 * 3600 })
        let seq = (before.map { [$0] } ?? []) + inRange
        guard seq.count >= 1 else { return [] }

        var used = 0.0      // 剩余度数下降（耗电）
        var charged = 0.0   // 剩余度数上升（充电）
        for i in 1..<seq.count {
            let d = seq[i].kwh - seq[i-1].kwh
            if d < 0 { used += -d } else { charged += d }
        }
        // 里程 = 首尾总里程差值
        let km = max(0, (seq.last?.odo ?? 0) - (seq.first?.odo ?? 0))
        // 自定义时段没有"费用"维度，用 0；日期用起日占位
        let day = Diary.ymd(customStart)
        return [EnergyDay(day: day, km: km, usedKwh: used, chargedKwh: charged, chargedCost: 0)]
    }

}

/// 2.52：充电记录列表（点「充电度数」卡片弹开）。
/// 逐条列出每次充电，支持补录、点单条看详情。
struct ChargeRecordsSheet: View {
    @ObservedObject var llb: LLBStore
    @State private var selectedRecord: ChargeRecord?
    @State private var showManualRecord = false
    /// 2.53：清空历史（只留今天）确认弹窗
    @State private var showClearConfirm = false

    var body: some View {
        NavigationView {
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 10) {
                    if llb.chargeRecords.isEmpty {
                        VStack(spacing: 10) {
                            Image(systemName: "bolt.circle")
                                .font(.system(size: 44))
                                .foregroundColor(UI.dim)
                            Text("还没有充电记录")
                                .font(.system(size: 15, weight: .medium))
                                .foregroundColor(UI.text)
                            Text("每次充电结束时，这里会自动记下时间、充入度数和充电位置；漏记的可以点右上角「补录」手动加一条。")
                                .font(.system(size: 12))
                                .foregroundColor(UI.dim)
                                .multilineTextAlignment(.center)
                                .lineSpacing(3)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.top, 80)
                        .padding(.horizontal, 24)
                    } else {
                        VStack(spacing: 0) {
                            ForEach(llb.chargeRecords.reversed()) { rec in
                                Button(action: { selectedRecord = rec }) {
                                    ChargeRecordRow(rec: rec, llb: llb)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .background(UI.card)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .stroke(UI.line, lineWidth: 1)
                        )
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 24)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("充电记录")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(
                leading: Button("关闭") { pm.wrappedValue.dismiss() }
                    .font(.system(size: 14))
                    .foregroundColor(UI.dim),
                trailing: HStack(spacing: 16) {
                    // 2.53：清空历史（只留今天）
                    if !llb.chargeRecords.isEmpty {
                        Button(action: { showClearConfirm = true }) {
                            Text("清空")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundColor(UI.bad)
                        }
                    }
                    Button(action: { showManualRecord = true }) {
                        HStack(spacing: 3) {
                            Image(systemName: "plus.circle.fill")
                                .font(.system(size: 14))
                            Text("补录")
                                .font(.system(size: 14, weight: .medium))
                        }
                        .foregroundColor(UI.accent)
                    }
                }
            )
        }
        .navigationViewStyle(.stack)
        .sheet(item: $selectedRecord) { rec in
            ChargeRecordDetailView(record: rec, llb: llb)
        }
        .sheet(isPresented: $showManualRecord) {
            ManualRecordSheet(llb: llb)
        }
        .alert(isPresented: $showClearConfirm) {
            Alert(
                title: Text("清空充电记录？"),
                message: Text("会删除今天之前的所有充电记录，只保留今天。删除后不可恢复。"),
                primaryButton: .destructive(Text("清空")) {
                    llb.clearChargeRecordsExceptToday()
                },
                secondaryButton: .cancel(Text("取消"))
            )
        }
    }

    @Environment(\.presentationMode) private var pm
}

/// 2.52：单条充电记录行（列表用）。
private struct ChargeRecordRow: View {
    let rec: ChargeRecord
    let llb: LLBStore

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(title)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundColor(UI.text)
                        if rec.isInProgress {
                            Text("充电中")
                                .font(.system(size: 10, weight: .medium))
                                .foregroundColor(UI.ok)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(UI.ok.opacity(0.12))
                                .clipShape(Capsule())
                        } else {
                            Text(rec.chargeTypeText)
                                .font(.system(size: 10, weight: .medium))
                                .foregroundColor(rec.chargeType == 1 ? UI.orange : UI.accent)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background((rec.chargeType == 1 ? UI.orange : UI.accent).opacity(0.12))
                                .clipShape(Capsule())
                        }
                    }
                    Text(subtitle)
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                if rec.cost > 0 {
                    HStack(spacing: 3) {
                        // 2.65：自动估价的费用标一个小「估」字，和手填确认过的区分开
                        if !rec.costConfirmed {
                            Text("估")
                                .font(.system(size: 9, weight: .semibold))
                                .foregroundColor(UI.dim)
                                .padding(.horizontal, 3)
                                .padding(.vertical, 1)
                                .background(UI.dim.opacity(0.14))
                                .clipShape(RoundedRectangle(cornerRadius: 3, style: .continuous))
                        }
                        Text(String(format: "¥%.2f", rec.cost))
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(UI.orange)
                    }
                }
                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(UI.dim)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            if rec.id != llb.chargeRecords.first?.id {
                Rectangle().fill(UI.line).frame(height: 1).padding(.leading, 14)
            }
        }
    }

    private var title: String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM-dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(rec.startAt)))
    }

    private var subtitle: String {
        var parts: [String] = []
        if rec.startKwh > 0 { parts.append(String(format: "%.1f→%.1f 度", rec.startKwh, rec.endKwh)) }
        if !rec.place.isEmpty { parts.append(rec.place) }
        if parts.isEmpty { return "充入 \(String(format: "%.1f", rec.kwh)) 度" }
        return parts.joined(separator: " · ")
    }
}

/// 2.35：单条充电记录详情页。
/// 展示起止时间、起止度数、充入度数、费用、充电位置；费用可手动填 / 改。
struct ChargeRecordDetailView: View {
    let record: ChargeRecord
    @ObservedObject var llb: LLBStore

    @State private var showCost = false
    /// 2.35：点小地图弹全屏地图
    @State private var showMap = false
    /// 2.53：删除确认弹窗
    @State private var showDeleteConfirm = false

    /// 实时取最新记录（费用改后立刻刷新显示）
    private var latest: ChargeRecord {
        return llb.chargeRecords.first(where: { $0.id == record.id }) ?? record
    }

    var body: some View {
        NavigationView {
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 0) {
                    // 头部：充入度数
                    VStack(alignment: .leading, spacing: 6) {
                        Text("充入电量")
                            .font(.system(size: 12))
                            .foregroundColor(UI.dim)
                        HStack(alignment: .firstTextBaseline, spacing: 4) {
                            Text(String(format: "%.2f", latest.kwh))
                                .font(.system(size: 34, weight: .semibold, design: .rounded))
                                .foregroundColor(UI.ok)
                            Text("度")
                                .font(.system(size: 13))
                                .foregroundColor(UI.dim)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .background(UI.card)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(UI.line, lineWidth: 1))

                    Rectangle().fill(UI.line).frame(height: 1).padding(.vertical, 18)

                    // 明细行
                    detailRow("开始充电", fmtClock(latest.startAt))
                    detailRow("结束充电", latest.endAt > 0 ? fmtClock(latest.endAt) : "—")
                    detailRow("充电耗时", latest.durationText)
                    detailRow("开始电量", latest.startKwh > 0 ? String(format: "%.2f 度", latest.startKwh) : "—")
                    detailRow("结束电量", latest.endKwh > 0 ? String(format: "%.2f 度", latest.endKwh) : "—")
                    detailRow("充电费用", latest.cost > 0 ? (latest.costConfirmed ? String(format: "¥%.2f", latest.cost) : String(format: "¥%.2f（自动估价）", latest.cost)) : "未填")
                    if let ppk = latest.pricePerKwh {
                        detailRow("本次单价", String(format: "¥%.3f / 度", ppk))
                    }
                    detailRow("充电位置", latest.place.isEmpty ? "未获取" : latest.place)

                    // 2.37：充电方式（快充/慢充切换）
                    chargeTypeRow

                    // 2.35：充电位置小地图（有坐标才显示），点一下弹全屏地图
                    if Geo.valid(latest.lat, latest.lng) {
                        Button(action: { showMap = true }) {
                            MiniMapView(lat: latest.lat, lng: latest.lng, title: latest.place.isEmpty ? "充电位置" : latest.place)
                                .frame(height: 140)
                                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                                        .stroke(UI.line, lineWidth: 1)
                                )
                                .overlay(
                                    HStack(spacing: 3) {
                                        Image(systemName: "map.fill")
                                            .font(.system(size: 11))
                                        Text("看地图")
                                            .font(.system(size: 11, weight: .medium))
                                    }
                                    .foregroundColor(.white)
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 5)
                                    .background(Color.black.opacity(0.55))
                                    .clipShape(Capsule())
                                    .padding(8),
                                    alignment: .bottomTrailing
                                )
                        }
                        .buttonStyle(.plain)
                        .padding(.vertical, 8)
                    }

                    Rectangle().fill(UI.line).frame(height: 1).padding(.vertical, 18)

                    // 费用操作
                    Button(action: { showCost = true }) {
                        HStack {
                            Image(systemName: "yensign.circle.fill")
                            Text(latest.cost > 0 ? "修改费用" : "填写费用")
                                .font(.system(size: 15, weight: .medium))
                            Spacer()
                        }
                        .foregroundColor(UI.accent)
                        .padding(16)
                        .frame(maxWidth: .infinity)
                        .background(UI.card)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(UI.line, lineWidth: 1))
                    }
                    .buttonStyle(.plain)

                    // 2.53：删除这条记录（补错 / 重复时用）
                    Button(action: { showDeleteConfirm = true }) {
                        HStack {
                            Image(systemName: "trash")
                            Text("删除这条记录")
                                .font(.system(size: 15, weight: .medium))
                            Spacer()
                        }
                        .foregroundColor(UI.bad)
                        .padding(16)
                        .frame(maxWidth: .infinity)
                        .background(UI.card)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(UI.line, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .padding(.top, 10)
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 30)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("充电记录")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(trailing:
                Button("关闭") { pm.wrappedValue.dismiss() }
                    .font(.system(size: 14))
                    .foregroundColor(UI.accent)
            )
        }
        .navigationViewStyle(.stack)
        .sheet(isPresented: $showCost) {
            CostInputSheet(title: "填写充电费用",
                           placeholder: "本次充电花了多少钱（元）",
                           hint: "修改后立即更新该条记录的充电费用与单价。",
                           okTitle: "保存",
                           initialValue: latest.cost) { value in
                if value >= 0 {
                    llb.setChargeCost(recordId: record.id, cost: value)
                }
            }
        }
        .fullScreenCover(isPresented: $showMap) {
            ChargeLocationMapView(lat: latest.lat, lng: latest.lng, place: latest.place)
        }
        .alert(isPresented: $showDeleteConfirm) {
            Alert(
                title: Text("删除这条充电记录？"),
                message: Text("删除后不可恢复。"),
                primaryButton: .destructive(Text("删除")) {
                    llb.deleteChargeRecord(recordId: record.id)
                    pm.wrappedValue.dismiss()
                },
                secondaryButton: .cancel(Text("取消"))
            )
        }
    }

    @Environment(\.presentationMode) private var pm

    /// 2.37：充电方式切换行（快充 / 慢充）
    private var chargeTypeRow: some View {
        HStack {
            Text("充电方式")
                .font(.system(size: 14))
                .foregroundColor(UI.dim)
            Spacer()
            Picker("", selection: Binding(
                get: { latest.chargeType },
                set: { llb.setChargeType(recordId: latest.id, type: $0) }
            )) {
                Text("慢充").tag(0)
                Text("快充").tag(1)
            }
            .pickerStyle(.segmented)
            .frame(width: 140)
        }
        .padding(.vertical, 8)
    }

    private func detailRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 14))
                .foregroundColor(UI.dim)
            Spacer()
            Text(value)
                .font(.system(size: 14, weight: .medium))
                .foregroundColor(UI.text)
                .multilineTextAlignment(.trailing)
        }
        .padding(.vertical, 8)
    }

    private func fmtClock(_ sec: Int64) -> String {
        guard sec > 0 else { return "—" }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM-dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(sec)))
    }
}

/// 2.35：单点可交互地图（可缩放/拖动，只放一个充电位置点）。
struct ChargeLocationMap: UIViewRepresentable {
    let lat: Double
    let lng: Double
    let title: String

    func makeUIView(context: Context) -> MKMapView {
        let mv = MKMapView()
        mv.isZoomEnabled = true
        mv.isScrollEnabled = true
        mv.isRotateEnabled = false
        mv.isPitchEnabled = false
        mv.showsCompass = true
        mv.showsUserLocation = false
        mv.pointOfInterestFilter = .includingAll
        return mv
    }

    func updateUIView(_ mv: MKMapView, context: Context) {
        // 只加一次注解，避免反复重设视野（用户拖走后不被拽回）
        if mv.annotations.isEmpty {
            let p = MapGeo.display(lat: lat, lng: lng)
            let c = CLLocationCoordinate2D(latitude: p.latitude, longitude: p.longitude)
            let a = MKPointAnnotation()
            a.coordinate = c
            a.title = title
            mv.addAnnotation(a)
            mv.setRegion(MKCoordinateRegion(center: c,
                                            latitudinalMeters: 400,
                                            longitudinalMeters: 400),
                         animated: false)
        }
    }
}

/// 2.35：充电位置全屏地图页。标题栏显示地名，点「关闭」返回。
struct ChargeLocationMapView: View {
    let lat: Double
    let lng: Double
    let place: String

    var body: some View {
        NavigationView {
            ChargeLocationMap(lat: lat, lng: lng, title: place.isEmpty ? "充电位置" : place)
                .ignoresSafeArea()
                .navigationTitle(place.isEmpty ? "充电位置" : place)
                .navigationBarTitleDisplayMode(.inline)
                .navigationBarItems(trailing:
                    Button("关闭") { pm.wrappedValue.dismiss() }
                        .font(.system(size: 14))
                        .foregroundColor(UI.accent)
                )
        }
        .navigationViewStyle(.stack)
    }

    @Environment(\.presentationMode) private var pm
}

/// 2.38：填写/修改充电费用的轻量输入弹层（iOS 14 兼容，替代带 TextField 的 alert）。
struct CostInputSheet: View {
    let title: String
    let placeholder: String
    let hint: String
    let okTitle: String
    var initialValue: Double = 0
    let onCommit: (Double) -> Void

    @State private var text = ""

    var body: some View {
        NavigationView {
            VStack(alignment: .leading, spacing: 16) {
                Text(hint)
                    .font(.system(size: 13))
                    .foregroundColor(UI.dim)
                TextField(placeholder, text: $text)
                    .keyboardType(.decimalPad)
                    .padding(12)
                    .background(UI.card)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(UI.line, lineWidth: 1))
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.top, 18)
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(
                leading:
                    Button("取消") { pm.wrappedValue.dismiss() }
                        .font(.system(size: 14))
                        .foregroundColor(UI.dim),
                trailing:
                    Button(okTitle) {
                        let v = Double(text.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
                        onCommit(v)
                        pm.wrappedValue.dismiss()
                    }
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(UI.accent)
            )
            .onAppear {
                if initialValue > 0 {
                    text = String(format: "%.2f", initialValue)
                }
            }
        }
        .navigationViewStyle(.stack)
    }

    @Environment(\.presentationMode) private var pm
}

/// 2.36：手动补录一次充电（冷启动漏记时的兜底）。
/// 填日期、充入度数（必填）、费用（可选），落盘成一条充电记录。
struct ManualRecordSheet: View {
    @ObservedObject var llb: LLBStore

    @State private var date = Date()
    @State private var kwh = ""
    @State private var cost = ""
    /// 2.37：补录时的充电方式（0=慢充，1=快充）
    @State private var chargeType = 0

    var body: some View {
        NavigationView {
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 18) {
                    // 日期
                    VStack(alignment: .leading, spacing: 8) {
                        Text("充电日期")
                            .font(.system(size: 13))
                            .foregroundColor(UI.dim)
                        DatePicker("", selection: $date, displayedComponents: [.date, .hourAndMinute])
                            .labelsHidden()
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    // 充入度数
                    VStack(alignment: .leading, spacing: 8) {
                        Text("充入度数（度）")
                            .font(.system(size: 13))
                            .foregroundColor(UI.dim)
                        TextField("例如 18.4", text: $kwh)
                            .keyboardType(.decimalPad)
                            .padding(12)
                            .background(UI.card)
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(UI.line, lineWidth: 1))
                    }

                    // 费用
                    VStack(alignment: .leading, spacing: 8) {
                        Text("充电费用（元，可选）")
                            .font(.system(size: 13))
                            .foregroundColor(UI.dim)
                        TextField("例如 25.30", text: $cost)
                            .keyboardType(.decimalPad)
                            .padding(12)
                            .background(UI.card)
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(UI.line, lineWidth: 1))
                    }

                    // 充电方式
                    VStack(alignment: .leading, spacing: 8) {
                        Text("充电方式")
                            .font(.system(size: 13))
                            .foregroundColor(UI.dim)
                        Picker("", selection: $chargeType) {
                            Text("慢充").tag(0)
                            Text("快充").tag(1)
                        }
                        .pickerStyle(.segmented)
                    }

                    // 提示：填了费用会自动算单价
                    if let k = Double(kwh), k > 0, let c = Double(cost), c > 0 {
                        Text(String(format: "本次单价 ¥%.3f / 度", c / k))
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(UI.accent)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 10)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("补录充电")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(
                leading:
                    Button("取消") { pm.wrappedValue.dismiss() }
                        .font(.system(size: 14))
                        .foregroundColor(UI.dim),
                trailing:
                    Button("保存") { commit() }
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(UI.accent)
            )
        }
        .navigationViewStyle(.stack)
    }

    @Environment(\.presentationMode) private var pm

    private func commit() {
        guard let k = Double(kwh.trimmingCharacters(in: .whitespacesAndNewlines)), k > 0 else { return }
        let c = Double(cost.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let ts = Int64(date.timeIntervalSince1970)
        llb.addChargeRecord(startAt: ts, gainedKwh: k, cost: c, lat: 0, lng: 0, place: "", chargeType: chargeType)
        pm.wrappedValue.dismiss()
    }
}

/// 2.50：车辆状态历史 —— 本地长期保存的状态快照，按时间倒序列出。
/// 数据来自 Store 的能耗/状态采样点（每 10 分钟一条、保留 90 天），云端清了也还在。
struct StatusHistoryView: View {
    private var samples: [EnergySample] {
        return Store.shared.loadEnergySamples().reversed()
    }

    var body: some View {
        NavigationView {
            ScrollView(.vertical, showsIndicators: false) {
                if samples.isEmpty {
                    VStack(spacing: 8) {
                        Image(systemName: "clock.badge.questionmark")
                            .font(.system(size: 40))
                            .foregroundColor(UI.dim)
                        Text("还没有历史快照")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundColor(UI.text)
                        Text("从安装这个版本起，App 每次刷新车辆状态（约 10 分钟一条）都会在这里存一份本地快照。之前的云端状态不保留历史，无法回补。")
                            .font(.system(size: 12))
                            .foregroundColor(UI.dim)
                            .multilineTextAlignment(.center)
                            .lineSpacing(3)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, 24)
                    .padding(.top, 80)
                } else {
                    VStack(spacing: 0) {
                        ForEach(samples) { s in
                            statusRow(s)
                            if s.id != samples.last?.id {
                                Rectangle().fill(UI.line).frame(height: 1).padding(.leading, 14)
                            }
                        }
                    }
                    .background(UI.card)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(UI.line, lineWidth: 1))
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 24)
                }
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("车辆状态历史")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(trailing:
                Button("关闭") { pm.wrappedValue.dismiss() }
                    .font(.system(size: 14))
                    .foregroundColor(UI.accent)
            )
        }
        .navigationViewStyle(.stack)
    }

    @Environment(\.presentationMode) private var pm

    private func statusRow(_ s: EnergySample) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(fmtTime(s.ts))
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(UI.text)
                Spacer()
                stateBadge(s)
            }
            // 三列关键读数
            HStack(spacing: 0) {
                metric("电压", s.voltage > 0 ? String(format: "%.1fV", s.voltage) : "—")
                metric("电流", s.current != 0 ? String(format: "%.1fA", s.current) : "—")
                metric("电量", s.soc > 0 ? String(format: "%.0f%%", s.soc) : "—")
            }
            HStack(spacing: 0) {
                metric("剩余", s.kwh > 0 ? String(format: "%.1f度", s.kwh) : "—")
                metric("总里程", s.odo > 0 ? String(format: "%.0fkm", s.odo) : "—")
                metric("续航", s.range > 0 ? String(format: "%.0fkm", s.range) : "—")
            }
            if s.batteryTemp > 0 || s.motorTemp > 0 {
                HStack(spacing: 0) {
                    if s.batteryTemp > 0 { metric("电池温", String(format: "%.0f℃", s.batteryTemp)) }
                    if s.motorTemp > 0 { metric("电机温", String(format: "%.0f℃", s.motorTemp)) }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    private func stateBadge(_ s: EnergySample) -> some View {
        HStack(spacing: 4) {
            if s.charging {
                Text("充电中")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundColor(UI.ok)
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(UI.ok.opacity(0.12)).clipShape(Capsule())
            } else if s.powered {
                Text("已上电")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundColor(UI.accent)
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(UI.accent.opacity(0.12)).clipShape(Capsule())
            }
            if let locked = s.locked {
                Text(locked ? "已锁" : "未锁")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundColor(locked ? UI.dim : UI.warn)
            }
        }
    }

    private func metric(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 3) {
            Text(label)
                .font(.system(size: 11))
                .foregroundColor(UI.dim)
            Text(value)
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(UI.text)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func fmtTime(_ ts: Int64) -> String {
        guard ts > 0 else { return "—" }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "MM-dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(ts)))
    }
}

// MARK: - 2.52 时段选择弹层

/// 时段选择结果：预设区间，或自定义起止日期。
enum RangePickerResult {
    case span(EnergyView.Span)
    case custom(start: Date, end: Date)
}

/// 2.52：时段选择弹层 —— 把原来的「本周/本月/今年/全部/自定义」分段选择器，
/// 换成一个按钮 + 本弹层。内含月历（点开始日期再点结束日期选区间）、
/// 快捷项（近7天/近30天/近一年/本月）、底部「全部日期/回到本月」。
/// iOS 14 兼容，用 LazyVGrid 自绘月历。
struct RangePickerSheet: View {
    let currentSpan: EnergyView.Span
    let start: Date
    let end: Date
    let onCommit: (RangePickerResult) -> Void

    @Environment(\.presentationMode) private var pm

    /// 当前显示的月份（默认本月）
    @State private var displayedMonth: Date = Date()
    /// 日历选区的起止（用户点第一下 = 开始，再点 = 结束）
    @State private var selStart: Date? = nil
    @State private var selEnd: Date? = nil

    private let cal = Calendar.current

    /// 2.67：状态快照只保留最近 90 天，早于这一天的日期无法还原，日历里置灰不可选。
    private var earliestSelectableDay: Date {
        let today = cal.startOfDay(for: Date())
        return cal.date(byAdding: .day, value: -89, to: today) ?? today
    }

    /// 2.67：上一个月里还有可选日期才允许往前翻月。
    private var canGoPrevMonth: Bool {
        guard let prev = cal.date(byAdding: .month, value: -1, to: displayedMonth) else { return false }
        let comps = cal.dateComponents([.year, .month], from: prev)
        guard let first = cal.date(from: comps),
              let days = cal.range(of: .day, in: .month, for: first),
              let last = cal.date(byAdding: .day, value: days.upperBound - 1, to: first) else { return false }
        return cal.startOfDay(for: last) >= earliestSelectableDay
    }

    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                ScrollView(.vertical, showsIndicators: false) {
                    VStack(alignment: .leading, spacing: 18) {
                        calendarHeader
                        calendarGrid

                        // 快捷选项
                        quickRow

                        // 提示（2.67：快照只保留 90 天，可选范围与之一致）
                        Text("点开始日期，再点结束日期（状态快照仅保留近 90 天，更早日期不可选）")
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 14)
                    .padding(.bottom, 20)
                }

                // 底部两个大按钮
                bottomBar
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("选择时段")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(
                leading: Button("取消") { pm.wrappedValue.dismiss() }
                    .font(.system(size: 14))
                    .foregroundColor(UI.dim),
                trailing: Button("确定") { commitCustom() }
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(UI.accent)
            )
        }
        .navigationViewStyle(.stack)
    }

    // MARK: 月历头部（月份切换）

    private var calendarHeader: some View {
        HStack(spacing: 16) {
            Button(action: { shiftMonth(-1) }) {
                Image(systemName: "chevron.left")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(canGoPrevMonth ? UI.accent : UI.dim.opacity(0.35))
                    .frame(width: 36, height: 36)
            }
            .buttonStyle(.plain)
            .disabled(!canGoPrevMonth)

            Spacer()
            Text(monthTitle(displayedMonth))
                .font(.system(size: 16, weight: .semibold))
                .foregroundColor(UI.text)
            Spacer()

            Button(action: { shiftMonth(1) }) {
                Image(systemName: "chevron.right")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(UI.accent)
                    .frame(width: 36, height: 36)
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: 月历网格

    private var calendarGrid: some View {
        let days = monthDays()
        let columns = Array(repeating: GridItem(.flexible(), spacing: 2), count: 7)
        return VStack(spacing: 6) {
            // 星期表头
            HStack(spacing: 0) {
                ForEach(["日", "一", "二", "三", "四", "五", "六"], id: \.self) { w in
                    Text(w)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(UI.dim)
                        .frame(maxWidth: .infinity)
                }
            }
            LazyVGrid(columns: columns, spacing: 2) {
                ForEach(days, id: \.self) { d in
                    if let date = d {
                        dayCell(date)
                    } else {
                        Color.clear.frame(height: 40)
                    }
                }
            }
        }
        .padding(12)
        .background(UI.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(UI.line, lineWidth: 1))
    }

    private func dayCell(_ date: Date) -> some View {
        let day = cal.component(.day, from: date)
        let isSelStart = selStart.map { cal.isDate($0, inSameDayAs: date) } ?? false
        let isSelEnd = selEnd.map { cal.isDate($0, inSameDayAs: date) } ?? false
        let inRange = isInSelectedRange(date)
        let isToday = cal.isDateInToday(date)
        // 2.67：早于快照保留期（近 90 天）的日期置灰、不可点
        let tooOld = cal.startOfDay(for: date) < earliestSelectableDay

        return Button(action: {
            if !tooOld { tapDay(date) }
        }) {
            ZStack {
                // 区间中间高亮
                if inRange && !isSelStart && !isSelEnd {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(UI.accent.opacity(0.14))
                }
                Text("\(day)")
                    .font(.system(size: 15, weight: isSelStart || isSelEnd ? .bold : .regular))
                    .foregroundColor(tooOld ? UI.dim.opacity(0.35)
                                     : (isSelStart || isSelEnd ? .white : (isToday ? UI.accent : UI.text)))
                    .frame(width: 36, height: 36)
                    .background(
                        isSelStart || isSelEnd ? UI.accent : Color.clear
                    )
                    .clipShape(Circle())
            }
            .frame(height: 40)
        }
        .buttonStyle(.plain)
        .disabled(tooOld)
    }

    // MARK: 快捷选项

    private var quickRow: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("快捷选择")
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(UI.dim)
            HStack(spacing: 8) {
                quickButton("近 7 天") { setQuick(days: 7) }
                quickButton("近 30 天") { setQuick(days: 30) }
            }
            HStack(spacing: 8) {
                // 2.67：状态快照只保留 90 天，快捷选项从「近一年」改为「近 90 天」
                quickButton("近 90 天") { setQuick(days: 90) }
                quickButton("本月") { setThisMonth() }
            }
        }
    }

    private func quickButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(UI.accent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(UI.card)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(UI.line, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    // MARK: 底部按钮

    private var bottomBar: some View {
        HStack(spacing: 10) {
            Button(action: { commitAll() }) {
                Text("全部日期")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundColor(UI.text)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                    .background(UI.cardHi)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
            .buttonStyle(.plain)

            Button(action: { resetToThisMonth() }) {
                Text("回到本月")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundColor(UI.text)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                    .background(UI.cardHi)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 16)
        .padding(.top, 8)
        .padding(.bottom, 16)
    }

    // MARK: 交互逻辑

    private func tapDay(_ date: Date) {
        if selStart == nil || (selStart != nil && selEnd != nil) {
            // 第一次点，或已选完重新开始
            selStart = date
            selEnd = nil
        } else if let s = selStart {
            // 第二次点：确定结束（如果早于开始，则交换）
            if date < s {
                selStart = date
                selEnd = s
            } else {
                selEnd = date
            }
        }
    }

    private func setQuick(days: Int) {
        let end = Date()
        let start = cal.date(byAdding: .day, value: -(days - 1), to: end) ?? end
        commit(start: start, end: end)
    }

    private func setThisMonth() {
        let now = Date()
        let start = cal.date(from: cal.dateComponents([.year, .month], from: now)) ?? now
        commit(start: start, end: now)
    }

    private func commitCustom() {
        guard let s = selStart, let e = selEnd else { return }
        commit(start: min(s, e), end: max(s, e))
    }

    private func commit(start s: Date, end e: Date) {
        onCommit(.custom(start: s, end: e))
        pm.wrappedValue.dismiss()
    }

    private func commitAll() {
        onCommit(.span(.all))
        pm.wrappedValue.dismiss()
    }

    private func resetToThisMonth() {
        let now = Date()
        let start = cal.date(from: cal.dateComponents([.year, .month], from: now)) ?? now
        selStart = start
        selEnd = now
        displayedMonth = now
    }

    private func shiftMonth(_ by: Int) {
        if by < 0 && !canGoPrevMonth { return }
        if let m = cal.date(byAdding: .month, value: by, to: displayedMonth) {
            displayedMonth = m
        }
    }

    // MARK: 工具

    private func monthTitle(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.dateFormat = "yyyy年M月"
        return f.string(from: d)
    }

    /// 本月所有日期（含前置空位补齐到周日开头）
    private func monthDays() -> [Date?] {
        let comps = cal.dateComponents([.year, .month], from: displayedMonth)
        guard let first = cal.date(from: comps) else { return [] }
        let range = cal.range(of: .day, in: .month, for: first) ?? 1..<1
        let firstWeekday = cal.component(.weekday, from: first) // 1=周日
        var result: [Date?] = []
        for _ in 1..<firstWeekday { result.append(nil) }
        for d in range {
            result.append(cal.date(byAdding: .day, value: d - 1, to: first))
        }
        return result
    }

    private func isInSelectedRange(_ date: Date) -> Bool {
        guard let s = selStart, let e = selEnd else { return false }
        let lo = min(s, e), hi = max(s, e)
        return date >= lo && date <= hi
    }
}


// ==========================================================================
//  SXKC/UI/MaintenanceView.swift  ——  车辆保养记录
// ==========================================================================

// MARK: - 2.50 车辆保养记录

/// 电车常见保养项目（预设勾选项）。用户可勾选，也可手动补自定义文字。
enum MaintenancePreset {
    static let items: [String] = [
        "齿轮油（减速器油）",
        "制动液",
        "冷却液（防冻液）",
        "空调滤芯",
        "制动系统检查",
        "轮胎换位 / 四轮定位",
        "电池（三电）检查",
        "高压线路检查",
        "底盘螺栓紧固",
        "雨刮器 / 雨刮水",
        "常规全车检查",
        "小电瓶（12V）检查"
    ]
}

/// 保养记录列表页：按里程倒序列出，顶部做「下次保养」提醒，右下「新增」。
struct MaintenanceView: View {
    @Environment(\.presentationMode) private var pm
    @State private var records: [MaintenanceRecord] = Store.shared.loadMaintenanceRecords()
    @State private var showEdit = false
    @State private var editing: MaintenanceRecord?

    /// 按里程降序（最新保养在最上）
    private var sorted: [MaintenanceRecord] {
        return records.sorted { $0.odo > $1.odo }
    }

    /// 下次保养提醒：取「下次保养里程」里最大的那条
    private var nextTip: (odo: Double, due: Bool)? {
        guard let latest = sorted.first(where: { $0.nextOdo > 0 }) else { return nil }
        let cur = currentOdo
        return (latest.nextOdo, cur >= latest.nextOdo)
    }

    /// 当前总里程（优先取车辆信息页的 B 账号读数，读不到则用最近一条保养里程兜底）
    private var currentOdo: Double {
        let m = LLBStore.shared.status?.mileage.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if let b = Double(m), b > 0 { return b }
        return sorted.first?.odo ?? 0
    }

    var body: some View {
        NavigationView {
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 0) {
                    // 顶部：下次保养提醒
                    if let tip = nextTip {
                        reminderBanner(nextOdo: tip.odo, due: tip.due, current: currentOdo)
                            .padding(.horizontal, 16)
                            .padding(.top, 12)
                    }

                    if sorted.isEmpty {
                        emptyView
                    } else {
                        VStack(spacing: 0) {
                            ForEach(sorted) { r in
                                recordRow(r)
                                if r.id != sorted.last?.id {
                                    Rectangle().fill(UI.line).frame(height: 1).padding(.leading, 14)
                                }
                            }
                        }
                        .background(UI.card)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(UI.line, lineWidth: 1))
                        .padding(.horizontal, 16)
                        .padding(.top, 12)
                    }

                    // 汇总
                    if !sorted.isEmpty {
                        summaryRow
                            .padding(.horizontal, 16)
                            .padding(.top, 14)
                    }
                }
                .padding(.bottom, 30)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle("车辆保养记录")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(
                leading: Button("关闭") { pm.wrappedValue.dismiss() }
                    .font(.system(size: 14))
                    .foregroundColor(UI.accent),
                trailing: Button(action: {
                    editing = nil
                    showEdit = true
                }) {
                    HStack(spacing: 3) {
                        Image(systemName: "plus.circle.fill").font(.system(size: 14))
                        Text("新增").font(.system(size: 14, weight: .medium))
                    }
                    .foregroundColor(UI.accent)
                }
            )
            .sheet(isPresented: $showEdit) {
                MaintenanceEditView(existing: editing, onSave: { reload() })
            }
        }
        .navigationViewStyle(.stack)
    }

    private func reload() {
        records = Store.shared.loadMaintenanceRecords()
    }

    /// 下次保养提醒横幅
    private func reminderBanner(nextOdo: Double, due: Bool, current: Double) -> some View {
        HStack(spacing: 10) {
            Image(systemName: due ? "exclamationmark.triangle.fill" : "bell.fill")
                .font(.system(size: 16))
                .foregroundColor(due ? UI.warn : UI.accent)
            VStack(alignment: .leading, spacing: 2) {
                Text(due ? "该保养了" : "下次保养提醒")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(due ? UI.warn : UI.text)
                if current > 0 {
                    Text(due
                         ? "当前里程 \(String(format: "%.0f", current)) km，已超过建议保养里程 \(String(format: "%.0f", nextOdo)) km"
                         : "建议保养里程 \(String(format: "%.0f", nextOdo)) km，当前 \(String(format: "%.0f", current)) km，还差 \(String(format: "%.0f", max(0, nextOdo - current))) km")
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(due ? UI.warn.opacity(0.10) : UI.accent.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(due ? UI.warn.opacity(0.3) : UI.accent.opacity(0.2), lineWidth: 1))
    }

    private var emptyView: some View {
        VStack(spacing: 8) {
            Image(systemName: "wrench.and.screwdriver")
                .font(.system(size: 40))
                .foregroundColor(UI.dim)
            Text("还没有保养记录")
                .font(.system(size: 15, weight: .medium))
                .foregroundColor(UI.text)
            Text("点右上角「新增」，手动记下里程、保养项目和费用。这些记录只存在本机，不会上传。")
                .font(.system(size: 12))
                .foregroundColor(UI.dim)
                .multilineTextAlignment(.center)
                .lineSpacing(3)
        }
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 24)
        .padding(.top, 80)
    }

    private var summaryRow: some View {
        HStack(spacing: 10) {
            statCell("保养次数", "\(sorted.count)", "次", UI.accent)
            statCell("累计费用", totalCost, "元", UI.orange)
        }
    }

    private var totalCost: String {
        let sum = records.reduce(0) { $0 + $1.cost }
        return sum > 0 ? String(format: "%.2f", sum) : "—"
    }

    private func statCell(_ title: String, _ value: String, _ unit: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.system(size: 12)).foregroundColor(UI.dim)
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(value)
                    .font(.system(size: 20, weight: .semibold, design: .rounded))
                    .foregroundColor(value == "—" ? UI.dim : color)
                Text(unit).font(.system(size: 11)).foregroundColor(UI.dim)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(UI.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(UI.line, lineWidth: 1))
    }

    private func recordRow(_ r: MaintenanceRecord) -> some View {
        Button(action: {
            editing = r
            showEdit = true
        }) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(String(format: "%.0f km", r.odo))
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundColor(UI.text)
                        Text(fmtDate(r.dateAt))
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                    }
                    Text(r.items.joined(separator: " · "))
                        .font(.system(size: 12))
                        .foregroundColor(UI.text.opacity(0.85))
                        .lineLimit(2)
                    if r.nextOdo > 0 {
                        Text("下次保养 \(String(format: "%.0f", r.nextOdo)) km")
                            .font(.system(size: 11))
                            .foregroundColor(UI.dim)
                    }
                }
                Spacer(minLength: 8)
                if r.cost > 0 {
                    Text(String(format: "¥%.0f", r.cost))
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(UI.orange)
                }
                Image(systemName: "chevron.right")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(UI.dim.opacity(0.55))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(PlainButtonStyle())
    }

    private func fmtDate(_ ts: Int64) -> String {
        guard ts > 0 else { return "—" }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(ts)))
    }
}

/// 新增 / 编辑一条保养记录。里程必填，项目可勾选+自定义，费用/下次里程/备注选填。
struct MaintenanceEditView: View {
    let existing: MaintenanceRecord?
    var onSave: () -> Void
    @Environment(\.presentationMode) private var pm

    @State private var date = Date()
    @State private var odo = ""
    @State private var selected: Set<String> = []
    @State private var customItem = ""
    @State private var cost = ""
    @State private var nextOdo = ""
    @State private var note = ""

    init(existing: MaintenanceRecord?, onSave: @escaping () -> Void) {
        self.existing = existing
        self.onSave = onSave
        if let e = existing {
            _date = State(initialValue: Date(timeIntervalSince1970: TimeInterval(e.dateAt)))
            _odo = State(initialValue: e.odo > 0 ? String(format: "%.0f", e.odo) : "")
            _selected = State(initialValue: Set(e.items.filter { MaintenancePreset.items.contains($0) }))
            _customItem = State(initialValue: e.items.filter { !MaintenancePreset.items.contains($0) }.joined(separator: "、"))
            _cost = State(initialValue: e.cost > 0 ? String(format: "%.2f", e.cost) : "")
            _nextOdo = State(initialValue: e.nextOdo > 0 ? String(format: "%.0f", e.nextOdo) : "")
            _note = State(initialValue: e.note)
        }
    }

    private var canSave: Bool {
        return (Double(odo) ?? 0) > 0
    }

    var body: some View {
        NavigationView {
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 18) {
                    // 保养日期
                    fieldLabel("保养日期")
                    DatePicker("", selection: $date, displayedComponents: [.date])
                        .labelsHidden()
                        .frame(maxWidth: .infinity, alignment: .leading)

                    // 里程（必填）
                    fieldLabel("保养时里程（km，必填）")
                    TextField("例如 12500", text: $odo)
                        .keyboardType(.numberPad)
                        .textField()

                    // 保养项目（预设勾选）
                    fieldLabel("保养项目（可多选，也可自定义）")
                    FlowChips(items: MaintenancePreset.items, selected: $selected)

                    // 自定义项目
                    TextField("其它项目（可选，多个用顿号分隔）", text: $customItem)
                        .textField()

                    // 费用
                    fieldLabel("保养费用（元，选填）")
                    TextField("例如 350", text: $cost)
                        .keyboardType(.decimalPad)
                        .textField()

                    // 下次保养里程
                    fieldLabel("下次建议保养里程（km，选填）")
                    TextField("例如 16500", text: $nextOdo)
                        .keyboardType(.numberPad)
                        .textField()

                    // 备注
                    fieldLabel("备注（选填）")
                    TextField("例如 换了后桥齿轮油", text: $note)
                        .textField()
                }
                .padding(16)
                .padding(.bottom, 20)
            }
            .background(UI.bg.ignoresSafeArea())
            .navigationTitle(existing == nil ? "新增保养记录" : "编辑保养记录")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarItems(
                leading: Button("取消") { pm.wrappedValue.dismiss() }
                    .font(.system(size: 14)).foregroundColor(UI.dim),
                trailing: Button("保存") { commit() }
                    .font(.system(size: 14, weight: .medium)).foregroundColor(UI.accent)
                    .disabled(!canSave)
                    .opacity(canSave ? 1 : 0.4)
            )
        }
        .navigationViewStyle(.stack)
    }

    private func fieldLabel(_ t: String) -> some View {
        Text(t).font(.system(size: 13)).foregroundColor(UI.dim)
    }

    private func commit() {
        guard let o = Double(odo.trimmingCharacters(in: .whitespacesAndNewlines)), o > 0 else { return }
        var items: [String] = []
        items.append(contentsOf: MaintenancePreset.items.filter { selected.contains($0) })
        let custom = customItem
            .split(separator: "、")
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        items.append(contentsOf: custom)

        let c = Double(cost.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let n = Double(nextOdo.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let ts = Int64(date.timeIntervalSince1970)
        let id = existing?.id ?? String(Int64(Date().timeIntervalSince1970))

        let rec = MaintenanceRecord(id: id, dateAt: ts, odo: o, items: items,
                                    cost: c, nextOdo: n, note: note)
        Store.shared.upsertMaintenanceRecord(rec)
        onSave()
        pm.wrappedValue.dismiss()
    }
}

/// 多选标签流式布局（保养项目勾选）
struct FlowChips: View {
    let items: [String]
    @Binding var selected: Set<String>

    var body: some View {
        FlexibleChipsLayout {
            ForEach(items, id: \.self) { item in
                let on = selected.contains(item)
                Button(action: { toggle(item) }) {
                    Text(item)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(on ? .white : UI.text)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(on ? UI.accent : UI.card)
                        .clipShape(Capsule())
                        .overlay(Capsule().stroke(on ? UI.accent : UI.line, lineWidth: 1))
                }
                .buttonStyle(PlainButtonStyle())
            }
        }
    }

    private func toggle(_ item: String) {
        if selected.contains(item) { selected.remove(item) } else { selected.insert(item) }
    }
}

/// 简单流式布局（iOS 14 用 LazyVGrid 自适应宽度实现换行）
struct FlexibleChipsLayout<Content: View>: View {
    private let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        let columns = [GridItem(.adaptive(minimum: 96), spacing: 8)]
        LazyVGrid(columns: columns, alignment: .leading, spacing: 8) {
            content
        }
    }
}

/// 文本输入框统一样式
extension View {
    func textField() -> some View {
        self
            .font(.system(size: 15))
            .padding(12)
            .background(UI.card)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(UI.line, lineWidth: 1))
    }
}


// ==========================================================================
//  SXKC/UI/LoginView.swift  ——  登录页
// ==========================================================================

struct LoginView: View {
    @EnvironmentObject var e: AutoEngine

    @State private var user: String = Store.shared.str(StoreKey.user)
    @State private var pass: String = ""
    @State private var busy = false
    @State private var err = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 14) {
                    AppLogo.view(62, radius: 15)
                    VStack(alignment: .leading, spacing: 5) {
                        Text("五菱控车")
                            .font(.system(size: 28, weight: .bold))
                            .foregroundColor(UI.text)
                        Text("iOS 版 · 蓝牙直连 + 网络兜底")
                            .font(.system(size: 12))
                            .foregroundColor(UI.dim)
                    }
                    Spacer(minLength: 0)
                }
                .padding(.top, 40)

                Card {
                    VStack(alignment: .leading, spacing: 14) {
                        SectionTitle(text: "账号登录")
                        TextField("手机号 / 账号", text: $user)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                            .keyboardType(.numberPad)
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: 10).fill(UI.cardHi))
                            .foregroundColor(UI.text)

                        SecureField("密码", text: $pass)
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: 10).fill(UI.cardHi))
                            .foregroundColor(UI.text)

                        if !err.isEmpty {
                            Text(err)
                                .font(.system(size: 12))
                                .foregroundColor(UI.bad)
                        }

                        Button {
                            submit()
                        } label: {
                            HStack {
                                if busy { ProgressView().progressViewStyle(CircularProgressViewStyle(tint: .white)) }
                                Text(busy ? "登录中…" : "登录")
                                    .font(.system(size: 16, weight: .semibold))
                            }
                            .foregroundColor(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background(RoundedRectangle(cornerRadius: 12).fill(UI.accent))
                        }
                        .disabled(busy || user.isEmpty || pass.isEmpty)
                    }
                }

                Card {
                    VStack(alignment: .leading, spacing: 8) {
                        SectionTitle(text: "第一次使用")
                        Text("1. 登录后拿到车机的 btkey（蓝牙密钥）\n2. 进「蓝牙诊断」，全量扫描，连上名字像车机的设备\n3. 连上后能看到 FFE0/FFE1 就是本车，会自动记住\n4. 之后主界面的开锁/锁车就会先走蓝牙")
                            .font(.system(size: 12))
                            .foregroundColor(UI.dim)
                            .lineSpacing(4)
                    }
                }

                VStack(spacing: 3) {
                    Text("作者：胖胖胖")
                        .font(.system(size: 11))
                        .foregroundColor(UI.dim)
                    Text("微信：zhengyongfu")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(UI.dim.opacity(0.85))
                }
                .frame(maxWidth: .infinity)
                .padding(.top, 4)
            }
            .padding(20)
        }
        .background(UI.bg.ignoresSafeArea())
    }

    private func submit() {
        busy = true
        err = ""
        e.login(user: user, password: pass) { ok, msg in
            busy = false
            if !ok { err = msg }
        }
    }
}


// ==========================================================================
//  SXKC/UI/CardOrderView.swift  ——  卡片排序页
// ==========================================================================

/// 卡片顺序与显示。用系统的 `List` + `onMove`，拖动手感就是 iOS 原生的那一套，
/// 不需要自己写手势（自研手势在后台恢复、长按与滚动抢事件这些地方很容易出问题）。
///
/// 拖动把手在右侧、显示开关在左侧：两者刻意分开放，避免手指打架。
/// 改一下立刻写本地并回到主界面生效，不设「保存」按钮 —— 多一次点击没有意义。
struct CardOrderView: View {
    @Environment(\.presentationMode) private var pm

    @State private var list: [CardID] = Cards.order
    @State private var hidden: Set<String> = Cards.hidden

    var body: some View {
        NavigationView {
            List {
                Section(
                    header: Text("按住右侧把手拖动排序"),
                    footer: Text("只有打开的卡片会显示在主界面。左侧开关只管显示，数据和功能都还在。"),
                ) {
                    ForEach(list, id: \.self) { c in
                        row(c)
                    }
                    .onMove(perform: move)
                }

                Section {
                    Button {
                        Cards.reset()
                        list = Cards.order
                        hidden = Cards.hidden
                    } label: {
                        Text("恢复默认顺序，全部显示")
                            .foregroundColor(UI.accent)
                    }
                }
            }
            .listStyle(GroupedListStyle())
            // 常开编辑态：直接就能拖，不用先点「编辑」
            .environment(\.editMode, .constant(.active))
            .navigationTitle("卡片")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("完成") { pm.wrappedValue.dismiss() }
                        .foregroundColor(UI.accent)
                }
            }
        }
        .navigationViewStyle(.stack)
    }

    private func row(_ c: CardID) -> some View {
        HStack(spacing: 12) {
            Toggle("", isOn: Binding(
                get: { !hidden.contains(c.rawValue) },
                set: { on in
                    // 最后一张不给关：关完主界面一片空白，比不给关更糟
                    if !on && list.filter({ !hidden.contains($0.rawValue) }).count <= 1 {
                        return
                    }
                    if on {
                        hidden.remove(c.rawValue)
                    } else {
                        hidden.insert(c.rawValue)
                    }
                    Cards.hidden = hidden
                }
            ))
            .labelsHidden()
            .toggleStyle(SwitchToggleStyle(tint: UI.accent))

            VStack(alignment: .leading, spacing: 2) {
                Text(c.title)
                    .font(.system(size: 15))
                    .foregroundColor(hidden.contains(c.rawValue) ? UI.dim : UI.text)
                Text(c.hint)
                    .font(.system(size: 10))
                    .foregroundColor(UI.dim)
                    .lineLimit(1)
            }

            Spacer(minLength: 0)
        }
        .padding(.vertical, 2)
        .listRowBackground(UI.card)
    }

    private func move(from: IndexSet, to: Int) {
        list.move(fromOffsets: from, toOffset: to)
        Cards.order = list
    }
}


// ==========================================================================
//  SXKC/SXKCApp.swift  ——  App 入口（含小组件按钮的 URL 处理）
// ==========================================================================

@main
struct SXKCApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var engine = AutoEngine.shared
    @Environment(\.scenePhase) private var phase
    /// 1.59：日夜皮肤。跟随系统 / 日间 / 夜间，改了立刻生效（@AppStorage 驱动整个 WindowGroup）。
    @AppStorage(StoreKey.theme) private var themeMode = ThemeMode.system.rawValue

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(engine)
                .preferredColorScheme((ThemeMode(rawValue: themeMode) ?? .system).scheme)
                // 2.01：`onOpenURL`（sxkc://unlock|lock|open）已删除。
                // 那个 scheme 原本只服务小组件按钮；小组件删掉后它成了一个
                // 无校验的外部开锁入口 —— 任意 App / 网页都能 open("sxkc://unlock")
                // 静默解锁车辆。现在 App 不再接受任何外部控车入口。
                .onAppear {
                    // 2.03：前台轮询节拍跟页面走 —— 车辆信息页 15 秒，其它页面 60 秒
                    // （没登录时轮询内部会跳过）。菱菱邦 B 账号是纯网络接口，不看蓝牙 / 通道模式。
                    LLBStore.shared.startPolling()
                }
                .onChange(of: phase) { p in
                    // 没有定时器之后，网络兜底就靠这一次「回到前台」。
                    if p == .active {
                        engine.onForeground()
                        // 1.88：回到前台也顺手刷一次 B 账号车况（有登录才刷；
                        // 2.03：门槛随页面档位 —— 车辆信息页 15 秒、其它页面 60 秒）
                        LLBStore.shared.startPolling()
                        LLBStore.shared.refreshIfStale()
                    } else if p == .background {
                        engine.onBackground()
                        // 1.93：进后台停掉 B 账号轮询，不偷跑网络
                        LLBStore.shared.stopPolling()
                    }
                }
        }
    }
}

/// 通知代理。
///
/// 两件事必须在这里做，SwiftUI 的 App 生命周期里没有对应的钩子：
/// 1. **前台也显示**：默认前台收到的本地通知是静默的，自动锁车就白发了；
/// 2. **「手动锁车」按钮**：连续 3 次没锁上时，点通知上的按钮直接在后台再锁一次，
///    不用先解锁手机、找到 App、再翻按钮 —— 那几秒钟可能正好是车门被拉开的几秒。
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification,
                                withCompletionHandler completionHandler:
                                    @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list, .sound])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        if response.actionIdentifier == Notify.actionManualLock {
            DispatchQueue.main.async {
                AutoEngine.shared.manualLockNow()
            }
        }
        completionHandler()
    }
}

struct RootView: View {
    @EnvironmentObject var e: AutoEngine
    /// 1.59：这里再挂一次主题，确保任何子页面 / sheet 关闭后主界面立刻换肤
    @AppStorage(StoreKey.theme) private var themeMode = ThemeMode.system.rawValue

    var body: some View {
        Group {
            if e.signedIn {
                MainView()
            } else {
                LoginView()
            }
        }
        .background(UI.bg.ignoresSafeArea())
        .preferredColorScheme((ThemeMode(rawValue: themeMode) ?? .system).scheme)
    }
}

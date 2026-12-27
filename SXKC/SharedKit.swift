import Foundation

/// 主 App 与小组件共享的一份「当前状态」快照。
///
/// iOS 的 App 和 Widget 扩展是**两个独立进程**：内存不互通，普通的
/// `UserDefaults.standard` 也各自一份。唯一能共享的是 App Group 容器。
/// 所以流程只能是：
///
///     主 App 状态一变 → 把快照写进 App Group → 小组件读出来画界面
///
/// 没有 App Group 就没法共享，这是 iOS 的硬限制，不是实现上偷懒。
/// 读不到时返回 `.empty`，小组件会显示「状态未知」，而不是编一个假状态出来——
/// 一个停在旧数据的「已锁车」，比明写「未知」危险得多。
///
/// 这个文件同时编进主 App 和小组件两个 target（见 project.yml），
/// 保证两边用的是同一套字段名和同一个 group id。
enum SharedKit {

    /// 必须和 project.yml 里 entitlements 的 group 一字不差
    static let groupId = "group.cn.sxkc.lite"

    private static let key = "sxkc.widget.snapshot"

    struct Snapshot: Codable, Equatable {
        /// 车锁上没锁上
        var armed: Bool
        /// 这个值是不是真的拿到过（没收到状态帧时是 false）
        var armedKnown: Bool
        /// 蓝牙连没连上
        var connected: Bool
        /// 距车多少米，< 0 表示未知
        var distance: Double
        /// 快照写入时刻（秒级时间戳），小组件用它算「几分钟前」
        var updatedAt: Double
        /// 最近一次操作结果，比如「开锁成功（蓝牙）」
        var lastResult: String

        static let empty = Snapshot(armed: false, armedKnown: false,
                                    connected: false, distance: -1,
                                    updatedAt: 0, lastResult: "")
    }

    static var defaults: UserDefaults? {
        UserDefaults(suiteName: groupId)
    }

    /// 有没有收到过主 App 写下的快照。
    ///
    /// 注意别用 `UserDefaults(suiteName:) != nil` 来判断 App Group 通不通 ——
    /// 那个调用即使容器不存在也会返回一个对象，永远非 nil，测不出来。
    /// 真正的判据是「里面有没有数据」：一直 false 说明要么 App Group 没生效，
    /// 要么主 App 从没连上过车。
    static var hasData: Bool {
        load().updatedAt > 0
    }

    static func save(_ s: Snapshot) {
        guard let d = defaults else { return }
        if let data = try? JSONEncoder().encode(s) {
            d.set(data, forKey: key)
        }
    }

    static func load() -> Snapshot {
        guard let d = defaults,
              let data = d.data(forKey: key),
              let s = try? JSONDecoder().decode(Snapshot.self, from: data) else {
            return .empty
        }
        return s
    }

    // MARK: 小组件按钮的跳转地址
    //
    // 小组件没法自己连蓝牙：系统不给 Widget 长连 BLE 的机会，而这台车机
    // 平时不广播、必须主动连才扫得到。所以按钮做的事情只能是「把 App 拉起来」，
    // 由 App 去真正下发开锁 / 锁车指令。这不是偷懒，是 iOS 的边界。

    static let unlockURL = URL(string: "sxkc://unlock")!
    static let lockURL = URL(string: "sxkc://lock")!
    static let openURL = URL(string: "sxkc://open")!

    // MARK: 1.87 「车辆信息」小组件（B 账号 / 菱菱邦读到的读数）

    private static let llbKey = "sxkc.widget.llb"

    /// 车辆信息小组件要显示的读数（全部字符串，空 = 没读到显示 —）。
    ///
    /// 和主快照分开存一个 key：主 App 每次锁车/距离变化重写 Snapshot 时
    /// 不会把这份读数冲掉。
    struct LLBInfo: Codable, Equatable {
        var carName = ""
        var health = ""
        var remainingEnergy = ""
        var batteryTemp = ""
        var motorTemp = ""
        var invTemp = ""
        var voltage = ""
        var lowBatVol = ""
        var current = ""
        var charging = ""
        var soc = ""
        var range = ""
        /// 1.93：车锁（"1" 已锁 / "0" 未锁）、上电/充电状态文案、总里程
        var locked = ""
        var powerText = ""
        var mileage = ""
        /// 主 App 最近一次读到车况的时刻（秒级时间戳）；0 = 还没读过
        var updatedAt: Double = 0

        static let empty = LLBInfo()

        /// 1.88：显式声明字段名，避免依赖编译器自动合成（解码容错要逐字段读）
        enum CodingKeys: String, CodingKey {
            case carName, health, remainingEnergy, batteryTemp, motorTemp, invTemp
            case voltage, lowBatVol, current, charging, soc, range, updatedAt
            case locked, powerText, mileage
        }

        // 缺字段的旧数据也能解出来（以后加字段不会把旧缓存读崩）
        init() {}

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            carName = (try? c.decode(String.self, forKey: .carName)) ?? ""
            health = (try? c.decode(String.self, forKey: .health)) ?? ""
            remainingEnergy = (try? c.decode(String.self, forKey: .remainingEnergy)) ?? ""
            batteryTemp = (try? c.decode(String.self, forKey: .batteryTemp)) ?? ""
            motorTemp = (try? c.decode(String.self, forKey: .motorTemp)) ?? ""
            invTemp = (try? c.decode(String.self, forKey: .invTemp)) ?? ""
            voltage = (try? c.decode(String.self, forKey: .voltage)) ?? ""
            lowBatVol = (try? c.decode(String.self, forKey: .lowBatVol)) ?? ""
            current = (try? c.decode(String.self, forKey: .current)) ?? ""
            charging = (try? c.decode(String.self, forKey: .charging)) ?? ""
            soc = (try? c.decode(String.self, forKey: .soc)) ?? ""
            range = (try? c.decode(String.self, forKey: .range)) ?? ""
            locked = (try? c.decode(String.self, forKey: .locked)) ?? ""
            powerText = (try? c.decode(String.self, forKey: .powerText)) ?? ""
            mileage = (try? c.decode(String.self, forKey: .mileage)) ?? ""
            updatedAt = (try? c.decode(Double.self, forKey: .updatedAt)) ?? 0
        }

        /// 小组件占位 / 预览用（数值来自 2026-12-27 实测）
        static var sample: LLBInfo {
            var x = LLBInfo()
            x.carName = "五菱 k-car"
            x.health = "93"
            x.remainingEnergy = "6.8"
            x.batteryTemp = "8"
            x.motorTemp = "9"
            x.invTemp = "8"
            x.voltage = "10.9"
            x.lowBatVol = "12.4"
            x.current = "0"
            x.locked = "1"
            x.powerText = "未上电"
            x.mileage = "68181"
            x.updatedAt = 1
            return x
        }
    }

    // MARK: 1.91 车况数据的两个共享通道（文件 + UserDefaults）
    //
    // 1.87~1.90 只走 `UserDefaults(suiteName:)`。旧「开关锁」小组件（Snapshot）
    // 一直正常，说明 App Group 本身是通的；但车况这份数据在真机上始终读不到，
    // 最可能的原因是 cfprefsd 对 suite 域的跨进程缓存：主 App 刚 set + synchronize，
    // 小组件进程（可能早已活着）读到的还是旧缓存；reload 多少次都一样。
    //
    // 1.91 起车况同时写两处：
    //   ① App Group 容器里的普通文件 `sxkc_llb.json`（原子写，绕开 cfprefsd 缓存）
    //   ② 原来的 UserDefaults suite（保留兼容）
    // 读的时候两边都读、取 updatedAt 更新的那份。
    // 文件通道失败不致命，偏好通道成功也算写成功；两个都失败才返回 false。

    private static let llbFile = "sxkc_llb.json"

    /// App Group 共享容器目录（Entitlements 没生效时为 nil）
    static var groupDir: URL? {
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId)
    }

    private static func llbFileURL() -> URL? {
        return groupDir?.appendingPathComponent(llbFile)
    }

    @discardableResult
    static func saveLLB(_ x: LLBInfo) -> Bool {
        guard let data = try? JSONEncoder().encode(x) else { return false }
        var ok = false

        // ① 文件通道
        if let u = llbFileURL() {
            do {
                try data.write(to: u, options: .atomic)
                ok = true
            } catch {
                // 忽略：还有偏好通道兜底
            }
        }

        // ② 偏好通道（1.87~1.90 的老路）
        if let d = defaults {
            d.set(data, forKey: llbKey)
            _ = d.synchronize()
            ok = true
        }
        return ok
    }

    private static func loadLLBFile() -> LLBInfo {
        guard let u = llbFileURL(),
              let data = try? Data(contentsOf: u),
              let x = try? JSONDecoder().decode(LLBInfo.self, from: data) else { return .empty }
        return x
    }

    private static func loadLLBDefaults() -> LLBInfo {
        guard let d = defaults, let data = d.data(forKey: llbKey),
              let x = try? JSONDecoder().decode(LLBInfo.self, from: data) else { return .empty }
        return x
    }

    /// 两边都读，谁的时间戳新用谁（正常一样；某一边缓存旧了也不会显示旧数据）
    static func loadLLB() -> LLBInfo {
        let f = loadLLBFile()
        let d = loadLLBDefaults()
        return f.updatedAt >= d.updatedAt ? f : d
    }

    /// 1.88 诊断：共享区里有没有这份原始数据（用来区分「没写进来」和「写了但解不出来」）。
    /// 1.91：文件通道或偏好通道任一有数据即算有。
    static func rawLLBExists() -> Bool {
        return llbFileURL().flatMap { try? Data(contentsOf: $0) } != nil
            || defaults?.data(forKey: llbKey) != nil
    }

    /// 1.91 诊断快照：两个通道各自是否可读、多少字节、时间戳。
    /// 设置页诊断行与小组件空态都用它，一眼能看出卡在「容器 / 文件 / 偏好」哪一环。
    struct LLBDiag {
        var container = false
        var fileBytes = 0
        var fileAt: Double = 0
        var defaultsBytes = 0
        var defaultsAt: Double = 0
    }

    static func llbDiag() -> LLBDiag {
        var r = LLBDiag()
        r.container = groupDir != nil
        if let u = llbFileURL(), let data = try? Data(contentsOf: u) {
            r.fileBytes = data.count
            r.fileAt = (try? JSONDecoder().decode(LLBInfo.self, from: data))?.updatedAt ?? 0
        }
        if let d = defaults, let data = d.data(forKey: llbKey) {
            r.defaultsBytes = data.count
            r.defaultsAt = (try? JSONDecoder().decode(LLBInfo.self, from: data))?.updatedAt ?? 0
        }
        return r
    }
}

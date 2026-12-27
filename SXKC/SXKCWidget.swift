import WidgetKit
import SwiftUI
import UIKit

// MARK: - 数据

struct SXEntry: TimelineEntry {
    let date: Date
    let snap: SharedKit.Snapshot
}

struct SXProvider: TimelineProvider {

    func placeholder(in context: Context) -> SXEntry {
        SXEntry(date: Date(),
                snap: SharedKit.Snapshot(armed: true, armedKnown: true,
                                         connected: true, distance: 42,
                                         updatedAt: Date().timeIntervalSince1970,
                                         lastResult: "开锁成功（蓝牙）"))
    }

    func getSnapshot(in context: Context, completion: @escaping (SXEntry) -> Void) {
        completion(SXEntry(date: Date(), snap: SharedKit.load()))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<SXEntry>) -> Void) {
        let e = SXEntry(date: Date(), snap: SharedKit.load())
        // 15 分钟只是兜底。真正让小组件变新的，是主 App 每次状态变化时
        // 调用的 WidgetCenter.reloadAllTimelines()——锁车、开关门、距离变化都会触发。
        completion(Timeline(entries: [e],
                            policy: .after(Date().addingTimeInterval(15 * 60))))
    }
}

// MARK: - 界面
//
// 排版原则（1.23 重写）：
//
// 1. **所有文字 lineLimit(1) + minimumScaleFactor**。小组件的容器宽度由系统给，
//    我们估算不准；一旦某段文字按自己的理想宽度撑开，整块内容就会比容器宽，
//    SwiftUI 不改尺寸而是**居中溢出**——表现就是左右两边都被切掉一截
//    （旧版标题左边缺字、右上「状态未知」右边缺字，就是这么来的）。
// 2. **按钮给固定高度**，不用 vertical padding 撑。padding 撑出来的高度
//    跟着字号和动态字体变，动态字体一放大，按钮就顶出小组件下沿。
// 3. **.frame 加在 Link 外面**，不加在 Link 里面的 Text 上。Link 会按自己算出的
//    理想尺寸参与布局，里面再写 maxWidth: .infinity 容易和它打架。
// 4. 距离未知时不再拼「-- 距离未知」两段，直接换一句 15 号的「距离未知」。

struct SXWidgetView: View {

    @Environment(\.widgetFamily) private var family
    var entry: SXEntry

    private var snap: SharedKit.Snapshot { entry.snap }

    // 配色跟主界面保持一致：绿=已锁、橙=未锁、灰=未知
    private let cOk = Color(red: 0.133, green: 0.773, blue: 0.369)
    private let cWarn = Color(red: 0.961, green: 0.620, blue: 0.043)
    private let cDim = Color.white.opacity(0.45)
    private let cFaint = Color.white.opacity(0.30)

    private var stateText: String {
        if !snap.armedKnown { return "状态未知" }
        return snap.armed ? "已锁车" : "未锁车"
    }

    private var stateColor: Color {
        if !snap.armedKnown { return cDim }
        return snap.armed ? cOk : cWarn
    }

    /// 距离未知时单独走一句话，不要拿 "--" 去占那个大字号的位置
    private var distKnown: Bool { return snap.distance >= 0 }

    private var distMain: String {
        if snap.distance < 1000 { return String(format: "%.0f", snap.distance) }
        return String(format: "%.1f", snap.distance / 1000)
    }

    private var distUnit: String { return snap.distance < 1000 ? "米" : "公里" }

    /// 快照有多旧。主 App 不跑了，小组件就停在最后一帧上，
    /// 这里必须如实写出来，不能让用户以为是刚读到的。
    private var agoText: String {
        guard snap.updatedAt > 0 else { return "还没同步过" }
        let d = Date().timeIntervalSince1970 - snap.updatedAt
        if d < 60 { return "刚刚同步" }
        if d < 3600 { return "\(Int(d / 60)) 分钟前" }
        if d < 86400 { return "\(Int(d / 3600)) 小时前" }
        return "\(Int(d / 86400)) 天前"
    }

    private var linkText: String { return snap.connected ? "已连接" : "未连接" }

    private var linkColor: Color { return snap.connected ? cOk : cFaint }

    var body: some View {
        Group {
            if family == .systemSmall {
                smallBody
            } else {
                mediumBody
            }
        }
        .widgetBackground(
            LinearGradient(colors: [Color(red: 0.106, green: 0.129, blue: 0.169),
                                    Color(red: 0.047, green: 0.059, blue: 0.078)],
                           startPoint: .topLeading,
                           endPoint: .bottomTrailing)
        )
    }

    // MARK: 小尺寸

    private var smallBody: some View {
        VStack(alignment: .leading, spacing: 0) {

            HStack(spacing: 5) {
                Circle().fill(stateColor).frame(width: 7, height: 7)
                Text(stateText)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(stateColor)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                Spacer(minLength: 0)
            }
            .frame(height: 16)

            Spacer(minLength: 2)

            // 距离：已知走大数字，未知就一句话，避免 "--" 和单位挤成两块
            Group {
                if distKnown {
                    HStack(alignment: .lastTextBaseline, spacing: 3) {
                        Text(distMain)
                            .font(.system(size: 27, weight: .bold, design: .rounded))
                            .foregroundColor(.white)
                            .lineLimit(1)
                            .minimumScaleFactor(0.6)
                        Text(distUnit)
                            .font(.system(size: 10))
                            .foregroundColor(cDim)
                            .lineLimit(1)
                    }
                } else {
                    Text("距离未知")
                        .font(.system(size: 15, weight: .medium))
                        .foregroundColor(cDim)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                }
            }
            .frame(height: 32, alignment: .leading)

            HStack(spacing: 6) {
                Circle().fill(linkColor).frame(width: 5, height: 5)
                Text(linkText)
                    .font(.system(size: 9))
                    .foregroundColor(cFaint)
                    .lineLimit(1)
                Spacer(minLength: 0)
            }
            .frame(height: 12)

            Spacer(minLength: 4)

            HStack(spacing: 6) {
                actionLink("开锁", url: SharedKit.unlockURL, color: cWarn, height: 28)
                actionLink("锁车", url: SharedKit.lockURL, color: cOk, height: 28)
            }
        }
    }

    // MARK: 中尺寸

    private var mediumBody: some View {
        VStack(alignment: .leading, spacing: 0) {

            // 第一行：名字 + 状态。名字给固定宽度优先级，避免和右边的状态互挤
            HStack(spacing: 6) {
                Text("五菱控车")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(cDim)
                    .tracking(0.3)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                Spacer(minLength: 4)
                Circle().fill(stateColor).frame(width: 7, height: 7)
                Text(stateText)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(stateColor)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
            }
            .frame(height: 18)

            Spacer(minLength: 2)

            // 第二行：距离（左）+ 蓝牙与同步时间（右）
            HStack(alignment: .bottom, spacing: 8) {

                Group {
                    if distKnown {
                        HStack(alignment: .lastTextBaseline, spacing: 3) {
                            Text(distMain)
                                .font(.system(size: 28, weight: .bold, design: .rounded))
                                .foregroundColor(.white)
                                .lineLimit(1)
                                .minimumScaleFactor(0.6)
                            Text(distUnit)
                                .font(.system(size: 11))
                                .foregroundColor(cDim)
                                .lineLimit(1)
                        }
                    } else {
                        Text("距离未知")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundColor(cDim)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                    }
                }
                .frame(height: 34, alignment: .bottomLeading)

                Spacer(minLength: 4)

                VStack(alignment: .trailing, spacing: 3) {
                    HStack(spacing: 4) {
                        Circle().fill(linkColor).frame(width: 5, height: 5)
                        Text(linkText)
                            .font(.system(size: 10))
                            .foregroundColor(cFaint)
                            .lineLimit(1)
                    }
                    Text(agoText)
                        .font(.system(size: 9))
                        .foregroundColor(cFaint.opacity(0.85))
                        .lineLimit(1)
                }
                .fixedSize(horizontal: true, vertical: false)
            }

            Spacer(minLength: 4)

            if !snap.lastResult.isEmpty {
                Text(snap.lastResult)
                    .font(.system(size: 10))
                    .foregroundColor(cDim)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                    .frame(height: 13, alignment: .leading)
            }

            Spacer(minLength: 4)

            HStack(spacing: 8) {
                actionLink("开锁", url: SharedKit.unlockURL, color: cWarn, height: 30)
                actionLink("锁车", url: SharedKit.lockURL, color: cOk, height: 30)
            }
        }
    }

    // MARK: 按钮

    /// 小组件里的按钮。
    ///
    /// 高度是**写死的**，不靠 vertical padding 撑：padding 撑出来的高度会跟着
    /// 动态字体一起变，用户一开大字模式，按钮就顶出小组件下沿（旧版就是这样）。
    @ViewBuilder
    private func actionLink(_ title: String, url: URL, color: Color, height: CGFloat) -> some View {
        Link(destination: url) {
            Text(title)
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(.white)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                .frame(maxWidth: .infinity)
                .frame(height: height)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(color.opacity(0.9))
                )
        }
        // frame 加在 Link 外面：Link 会按自己的理想尺寸参与布局，
        // 里面再写 maxWidth: .infinity 容易和它打架，撑宽整块内容。
        .frame(maxWidth: .infinity, minHeight: height, maxHeight: height)
    }
}

// MARK: - iOS 17 的背景规则
//
// iOS 17 起，小组件必须用 containerBackground 铺底，用 .background 会被系统
// 套上一层默认底色。这里两个分支都写上，14 / 15 / 16 / 17 都能正常显示。

extension View {
    @ViewBuilder
    func widgetBackground<V: View>(_ v: V) -> some View {
        if #available(iOS 17.0, *) {
            containerBackground(for: .widget) { v }
        } else {
            background(v)
        }
    }
}

// MARK: - 入口

struct SXWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "SXKCWidget", provider: SXProvider()) { entry in
            SXWidgetView(entry: entry)
        }
        .configurationDisplayName("开关锁与距离")
        .description("显示车辆锁止状态和距车距离，点一下就能开锁或锁车。")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

// MARK: - 1.87 车辆信息小组件（菱菱邦 B 账号读数）

struct LLBEntry: TimelineEntry {
    let date: Date
    let info: SharedKit.LLBInfo
    /// 1.91：车况读数还没同步到时的兜底内容（旧「开关锁与距离」快照）
    let snap: SharedKit.Snapshot
}

struct LLBProvider: TimelineProvider {

    func placeholder(in context: Context) -> LLBEntry {
        LLBEntry(date: Date(), info: SharedKit.LLBInfo.sample,
                 snap: SharedKit.Snapshot(armed: true, armedKnown: true,
                                          connected: true, distance: 42,
                                          updatedAt: Date().timeIntervalSince1970,
                                          lastResult: ""))
    }

    func getSnapshot(in context: Context, completion: @escaping (LLBEntry) -> Void) {
        completion(LLBEntry(date: Date(), info: SharedKit.loadLLB(),
                            snap: SharedKit.load()))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<LLBEntry>) -> Void) {
        let info = SharedKit.loadLLB()
        let e = LLBEntry(date: Date(), info: info, snap: SharedKit.load())
        // 1.88：还没数据时 2 分钟后再读一次（刚登录 / 刚刷新很快能看到，不用等 15 分钟）；
        // 有数据后 15 分钟兜底。真正让小组件变新的还是主 App 每次读到车况的 reload。
        let gap: TimeInterval = info.updatedAt > 0 ? 15 * 60 : 2 * 60
        completion(Timeline(entries: [e], policy: .after(Date().addingTimeInterval(gap))))
    }
}

/// 车辆信息小组件（中号，2 列 × 4 行，对齐 52Car / 原版那张「车辆信息」卡片）：
/// 电池健康度 / 电池剩余度数 / 电池温度 / 电机温度 / 控制器温度 / 当前电压 / 小电瓶电压 / 当前电流。
///
/// 数据由主 App 的 LLBStore 读到车况后写进 App Group（SharedKit.saveLLB），
/// 小组件自己不联网。
struct LLBWidgetView: View {

    var entry: LLBEntry

    private var info: SharedKit.LLBInfo { entry.info }
    private var hasData: Bool { info.updatedAt > 0 }
    private var snap: SharedKit.Snapshot { entry.snap }
    private var hasSnap: Bool { snap.updatedAt > 0 && snap.armedKnown }

    private let ink = Color(UIColor.label)
    private let dim = Color(UIColor.secondaryLabel)
    private let cGreen = Color(red: 0.133, green: 0.773, blue: 0.369)
    private let cOrange = Color(red: 0.961, green: 0.620, blue: 0.043)
    private let cBlue = Color(red: 0.039, green: 0.424, blue: 1.0)

    private var refreshText: String {
        guard info.updatedAt > 0 else { return "" }
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.dateFormat = "HH:mm"
        return "刷新 " + f.string(from: Date(timeIntervalSince1970: info.updatedAt))
    }

    /// 1.93：车名 · 车锁 · 上电/充电中的一行副标题（没有的项不拼）
    private var statusLine: String {
        var parts: [String] = [info.carName.isEmpty ? "五菱 k-car" : info.carName]
        if info.locked == "1" { parts.append("已锁车") }
        else if info.locked == "0" { parts.append("未锁车") }
        if info.charging == "1" { parts.append("充电中") }
        else if !info.powerText.isEmpty { parts.append(info.powerText) }
        return parts.joined(separator: " · ")
    }

    private struct Cell {
        let label: String
        let value: String
        let unit: String
        let icon: String
        let color: Color
    }

    private var cells: [Cell] {
        return [
            Cell(label: "电池健康度", value: info.health, unit: "%", icon: "heart.fill", color: cGreen),
            Cell(label: "电池剩余度数", value: info.remainingEnergy, unit: "度", icon: "battery.100", color: cBlue),
            Cell(label: "电池温度", value: info.batteryTemp, unit: "℃", icon: "thermometer", color: cOrange),
            Cell(label: "电机温度", value: info.motorTemp, unit: "℃", icon: "thermometer", color: cOrange),
            Cell(label: "控制器温度", value: info.invTemp, unit: "℃", icon: "cpu", color: cOrange),
            Cell(label: "当前电压", value: info.voltage, unit: "V", icon: "bolt.fill", color: cBlue),
            Cell(label: "小电瓶电压", value: info.lowBatVol, unit: "V", icon: "battery.100", color: cBlue),
            Cell(label: "当前电流", value: info.current, unit: "A", icon: "bolt.horizontal.fill", color: cOrange)
        ]
    }

    var body: some View {
        Group {
            if hasData {
                content
            } else if hasSnap {
                // 1.91：车况还没同步到时先显示锁车/距离快照，不再是一张只有提示语的空卡
                snapshotFallback
            } else {
                emptyView
            }
        }
        .widgetBackground(Color(UIColor.systemBackground))
        // 1.88：点小组件打开 App 刷新车况（没数据时也方便直接去刷新）
        .widgetURL(SharedKit.openURL)
    }

    /// 1.91：车况读数缺失时的兜底——显示旧「开关锁与距离」快照（那条通道一直正常）。
    private var snapshotFallback: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Text("五菱控车")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(dim)
                Spacer(minLength: 4)
                Circle()
                    .fill(snap.armed ? cGreen : cOrange)
                    .frame(width: 7, height: 7)
                Text(snap.armed ? "已锁车" : "未锁车")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(snap.armed ? cGreen : cOrange)
                    .lineLimit(1)
            }
            .frame(height: 18)

            Spacer(minLength: 4)

            if snap.distance >= 0 {
                HStack(alignment: .lastTextBaseline, spacing: 3) {
                    Text(snap.distance < 1000 ? String(format: "%.0f", snap.distance)
                                              : String(format: "%.1f", snap.distance / 1000))
                        .font(.system(size: 28, weight: .bold, design: .rounded))
                        .foregroundColor(ink)
                        .lineLimit(1)
                        .minimumScaleFactor(0.6)
                    Text(snap.distance < 1000 ? "米" : "公里")
                        .font(.system(size: 11))
                        .foregroundColor(dim)
                }
            } else {
                Text("距离未知")
                    .font(.system(size: 16, weight: .medium))
                    .foregroundColor(dim)
            }

            Spacer(minLength: 4)

            Text("车辆信息还没同步到 · 点开 App 刷新车况")
                .font(.system(size: 10))
                .foregroundColor(dim)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 6) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("车辆信息")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(ink)
                        .lineLimit(1)
                    Text(statusLine)
                        .font(.system(size: 10.5))
                        .foregroundColor(dim)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                }
                Spacer(minLength: 4)
                Text(refreshText)
                    .font(.system(size: 10))
                    .foregroundColor(dim)
                    .lineLimit(1)
            }
            .frame(height: 32, alignment: .top)

            Spacer(minLength: 4)

            VStack(spacing: 7) {
                ForEach(0..<4, id: \.self) { r in
                    HStack(spacing: 10) {
                        cellView(cells[r * 2])
                        cellView(cells[r * 2 + 1])
                    }
                }
            }
        }
    }

    private func cellView(_ c: Cell) -> some View {
        HStack(spacing: 4) {
            Image(systemName: c.icon)
                .font(.system(size: 10, weight: .semibold))
                .foregroundColor(c.color)
                .frame(width: 13)
            Text(c.label)
                .font(.system(size: 10.5))
                .foregroundColor(dim)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Spacer(minLength: 2)
            // 注意：Font.monospacedDigit() 是 iOS 15 才有的，本工程最低 iOS 14，用普通字体
            Text(c.value.isEmpty ? "—" : c.value)
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(c.value.isEmpty ? dim : ink)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            if !c.value.isEmpty {
                Text(c.unit)
                    .font(.system(size: 9.5))
                    .foregroundColor(dim)
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// 1.88：空状态分三种，一眼知道卡在哪一环：
    /// - 共享区里根本没有车况数据（主 App 还没写进来）
    /// - 有原始数据但解不出来（数据坏了 / 版本不一致）
    /// - 旧「开关锁」快照有数据、车况没有（说明 App Group 通，只是车况没同步到）
    private var emptyHint: String {
        let d = SharedKit.llbDiag()
        if d.fileBytes > 0 || d.defaultsBytes > 0 {
            return "已有车况数据但读不出来 · 请重装本版"
        }
        if !d.container {
            return "共享区不可用 · 请用 TrollStore 安装本版"
        }
        if SharedKit.hasData {
            return "共享区正常，还没收到车况 · 打开 App 刷新一次"
        }
        return "打开「五菱控车 → 设置 → 车辆信息与充电」登录后显示"
    }

    private var emptyView: some View {
        let d = SharedKit.llbDiag()
        return VStack(spacing: 6) {
            Image(systemName: "car.fill")
                .font(.system(size: 22, weight: .semibold))
                .foregroundColor(dim)
            Text("车辆信息")
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(ink)
            Text(emptyHint)
                .font(.system(size: 10.5))
                .foregroundColor(dim)
                .multilineTextAlignment(.center)
                .lineLimit(2)
                .minimumScaleFactor(0.85)
            // 1.91 诊断：哪条通道有数据一眼可见（容器 / 文件 / 偏好）
            Text("容器\(d.container ? "✓" : "✗") 文件\(d.fileBytes > 0 ? "✓" : "✗") 偏好\(d.defaultsBytes > 0 ? "✓" : "✗")")
                .font(.system(size: 9))
                .foregroundColor(dim.opacity(0.7))
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct SXLLBWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "SXKCWidgetLLB", provider: LLBProvider()) { entry in
            LLBWidgetView(entry: entry)
        }
        .configurationDisplayName("车辆信息")
        .description("显示电池健康度、剩余度数、电池/电机/控制器温度、电压、电流等读数。")
        .supportedFamilies([.systemMedium])
    }
}

@main
struct SXWidgetBundle: WidgetBundle {
    @WidgetBundleBuilder
    var body: some Widget {
        SXWidget()
        SXLLBWidget()
    }
}

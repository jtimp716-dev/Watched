import SwiftUI
import AVKit
import Security

private let host = URL(string: "https://watched.cx/")!
struct Session: Codable {
    let accessToken: String
    let refreshToken: String?
    let expiresAt: Int64?
    var expiration: Date? {
        guard let raw = expiresAt, raw > 0 else { return nil }
        let seconds = raw > 100_000_000_000 ? Double(raw) / 1000 : Double(raw)
        return Date(timeIntervalSince1970: seconds)
    }
    func remainingSeconds(at date: Date = Date()) -> Int? {
        guard let expiration else { return nil }
        let value = expiration.timeIntervalSince(date)
        guard value.isFinite, abs(value) < 100_000_000_000 else { return nil }
        return Int(value)
    }
}
struct PairCode: Decodable {
    let code: String
    let pollToken: String
    let expiresIn: Int?
}
struct PollReply: Decodable { let status: String; let session: Session? }
struct RefreshReply: Decodable { let session: Session }
struct Title: Codable, Identifiable {
    let id: Int
    let type: String
    let title: String
    let poster: String?
    let backdrop: String?
    let overview: String?
    let year: String?
}
struct Rail: Decodable { let title: String; let items: [Title] }
struct Home: Decodable {
    let hero: [Title]?
    let rails: [Rail]?
    let spotlight: Title?
}
struct SearchReply: Decodable { let items: [Title] }
struct Profile: Decodable, Identifiable { let id: String; let name: String }
struct Profiles: Decodable { let profiles: [Profile] }
struct Channel: Decodable, Identifiable {
    let key: String
    let name: String
    let logo: String?
    let category: String?
    var id: String { key }
}
struct Live: Decodable { let channels: [Channel] }
struct Source: Decodable { let playbackId: String; let label: String }
struct Sources: Decodable { let sources: [Source] }
struct Season: Decodable, Identifiable {
    let number: Int
    let name: String?
    var id: Int { number }
}
struct Episode: Decodable, Identifiable {
    let number: Int
    let title: String?
    var id: Int { number }
}
struct Detail: Decodable { let title: Title; let seasons: [Season]? }
struct SeasonPage: Decodable { let episodes: [Episode] }
struct LibraryItem: Decodable { let title: Title }
struct LibraryReply: Decodable { let items: [LibraryItem] }
struct ContinueItem: Decodable {
    let title: Title
    let positionSec: Int?
    let season: Int?
    let episode: Int?
}
struct ContinueReply: Decodable { let items: [ContinueItem] }

enum ServiceError: LocalizedError {
    case http(Int, String), missingSession, missingProfile, noMedia
    var errorDescription: String? {
        switch self {
        case .http(let code, let endpoint): return "\(endpoint): HTTP \(code)."
        case .missingSession: return "Link your account first."
        case .missingProfile: return "Select a profile under Profiles before playback."
        case .noMedia: return "No directly playable tvOS-compatible HTTPS media URL was returned."
        }
    }
}
enum SecureSession {
    static let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "dev.watched.tvos.session", kSecAttrAccount as String: "session"]
    static func read() -> Session? {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(Session.self, from: data)
    }
    static func save(_ session: Session?) {
        SecItemDelete(query as CFDictionary)
        guard let session, let data = try? JSONEncoder().encode(session) else { return }
        var q = query
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }
}
@MainActor final class Model: ObservableObject {
    @Published var session = SecureSession.read()
    @Published var pairing: PairCode?
    @Published var pairingBusy = false
    @Published var pairingMessage = ""
    private var pairingGeneration = UUID()
    @Published var profile: Profile?
    @Published var profiles: [Profile] = []
    @Published var rails: [Rail] = []
    @Published var channels: [Channel] = []
    @Published var results: [Title] = []
    @Published var library: [Title] = []
    @Published var recent: [Title] = []
    @Published var message = ""
    @Published var busy = false
    @Published var player: AVPlayer?
    private var pairTask: Task<Void, Never>?
    private var refreshTask: Task<Session, Error>?
    private var lastRefreshSummary = "no refresh in this launch"
    private var serverClockOffset: TimeInterval?
    func request(_ path: String, method: String = "GET", query: [URLQueryItem] = [], body: [String: Any]? = nil, auth: Bool = true, retry: Bool = true) async throws -> Data {
        var components = URLComponents(url: host.appendingPathComponent("api/tvapp/v1/" + path), resolvingAgainstBaseURL: false)!
        if !query.isEmpty { components.queryItems = query }
        var req = URLRequest(url: components.url!)
        req.httpMethod = method
        req.timeoutInterval = 25
        req.cachePolicy = .reloadIgnoringLocalCacheData
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if auth, let session { req.setValue("Bearer " + session.accessToken, forHTTPHeaderField: "Authorization") }
        if auth, let profile { req.setValue(profile.id, forHTTPHeaderField: "X-Watched-Profile") }
        if let body { req.httpBody = try JSONSerialization.data(withJSONObject: body); req.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        let sentToken = auth ? session?.accessToken : nil
        let (data, response) = try await URLSession.shared.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if let http = response as? HTTPURLResponse,
           let dateHeader = http.value(forHTTPHeaderField: "Date") {
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
            if let serverDate = formatter.date(from: dateHeader) {
                serverClockOffset = serverDate.timeIntervalSinceNow
            }
        }
        if status == 401, auth, retry, let sentToken, session != nil, path != "device/signout" {
            if session?.accessToken == sentToken {
                try await refreshSession()
            }
            return try await request(path, method: method, query: query, body: body, auth: auth, retry: false)
        }
        guard (200..<300).contains(status) else {
            var endpoint = method + " " + path
            if path == "play" && status == 401 {
                let reason = Self.authorizationReason(data)
                let expiry = session?.remainingSeconds().map { String($0) + "s remaining (device clock)" } ?? "expiry unknown"
                let clock = serverClockOffset.map { abs($0) > 120 ? "clock differs from server" : "clock OK" } ?? "server clock unknown"
                endpoint += " [" + reason + "; " + lastRefreshSummary + "; " + expiry + "; " + clock + "]"
            }
            throw ServiceError.http(status, endpoint)
        }
        return data
    }
    private static func authorizationReason(_ data: Data) -> String {
        var values: [String] = []
        if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            for key in ["error", "code", "message", "detail", "reason"] {
                if let str = obj[key] as? String { values.append(str) }
                if let nested = obj[key] as? [String: Any] {
                    for name in ["code", "message", "reason"] {
                        if let str = nested[name] as? String { values.append(str) }
                    }
                }
            }
        }
        let reason = values.joined(separator: " ").lowercased()
        if reason.contains("expired") { return "expired session" }
        if reason.contains("invalid_token") || reason.contains("invalid token") { return "invalid token" }
        if reason.contains("profile") { return "profile authorization" }
        if reason.contains("subscription") || reason.contains("entitlement") { return "subscription or entitlement required" }
        if reason.contains("device") || reason.contains("client") || reason.contains("platform") { return "device or client authorization" }
        if reason.contains("scope") || reason.contains("permission") { return "permission or scope required" }
        if reason.contains("token") || reason.contains("session") { return "token or session rejected" }
        return "server reason unavailable"
    }
    func refreshSession() async throws {
        if let pending = refreshTask {
            _ = try await pending.value
            return
        }
        guard let old = session, let token = old.refreshToken, !token.isEmpty else {
            throw ServiceError.http(401, "Session has no refresh token; sign out and link again")
        }
        let task = Task<Session, Error> {
            let response = try await decode(RefreshReply.self, "device/refresh", method: "POST", body: ["refreshToken": token], auth: false)
            try Task.checkCancellation()
            guard self.session?.accessToken == old.accessToken else { throw CancellationError() }
            self.lastRefreshSummary = response.session.accessToken == old.accessToken ? "refresh returned same token" : "refresh returned new token"
            self.session = response.session
            SecureSession.save(response.session)
            return response.session
        }
        refreshTask = task
        defer { refreshTask = nil }
        _ = try await task.value
    }
    func decode<T: Decodable>(_ type: T.Type, _ path: String, method: String = "GET", query: [URLQueryItem] = [], body: [String: Any]? = nil, auth: Bool = true) async throws -> T {
        let data = try await request(path, method: method, query: query, body: body, auth: auth)
        return try JSONDecoder().decode(type, from: data)
    }
    func perform(_ action: () async throws -> Void) async {
        busy = true; message = ""
        defer { busy = false }
        do { try await action() } catch is CancellationError {} catch { message = error.localizedDescription }
    }
    func startPair() {
        pairTask?.cancel()
        let generation = UUID()
        pairingGeneration = generation
        pairing = nil
        pairingBusy = true
        pairingMessage = "Requesting a linking code…"
        pairTask = Task {
            defer { if pairingGeneration == generation { pairingBusy = false } }
            do {
                let code = try await decode(PairCode.self, "device/code", method: "POST", auth: false)
                try Task.checkCancellation()
                guard pairingGeneration == generation else { return }
                pairing = code
                pairingMessage = "Waiting for you to authorize this Apple TV."
                let end = Date().addingTimeInterval(Double(code.expiresIn ?? 300))
                while Date() < end {
                    try await Task.sleep(nanoseconds: 3_000_000_000)
                    let reply = try await decode(PollReply.self, "device/poll", method: "POST", body: ["pollToken": code.pollToken], auth: false)
                    try Task.checkCancellation()
                    guard pairingGeneration == generation else { return }
                    if let new = reply.session {
                        session = new
                        SecureSession.save(new)
                        pairing = nil
                        pairingMessage = "Account linked successfully."
                        do {
                            profiles = try await decode(Profiles.self, "profiles").profiles
                            if profiles.count == 1 { profile = profiles.first }
                            if profiles.count > 1 { pairingMessage = "Account linked. Select your profile in Profiles." }
                        } catch {
                            pairingMessage = "Account linked, but profiles failed: " + error.localizedDescription
                        }
                        return
                    }
                    if reply.status.lowercased() == "expired" { break }
                }
                pairing = nil
                pairingMessage = "Link code expired. Select Sign In to request a new code."
            } catch is CancellationError {
                return
            } catch {
                guard pairingGeneration == generation else { return }
                pairing = nil
                if let decoding = error as? DecodingError {
                    switch decoding {
                    case .keyNotFound(let key, _): pairingMessage = "Linking response missing field: " + key.stringValue
                    case .typeMismatch(_, let context), .valueNotFound(_, let context), .dataCorrupted(let context):
                        pairingMessage = "Unexpected linking response at " + context.codingPath.map(\.stringValue).joined(separator: ".")
                    @unknown default: pairingMessage = "Could not read the linking response."
                    }
                } else {
                    pairingMessage = "Linking failed: " + error.localizedDescription
                }
            }
        }
    }
    func cancelPair() {
        pairingGeneration = UUID()
        pairTask?.cancel()
        pairing = nil
        pairingBusy = false
        pairingMessage = ""
    }
    func signOut() async {
        cancelPair()
        refreshTask?.cancel()
        if session != nil { _ = try? await request("device/signout", method: "POST") }
        session = nil; SecureSession.save(nil); profile = nil; profiles = []; rails = []; library = []; recent = []; channels = []
    }
    func loadHome(_ kind: String? = nil) async {
        await perform {
            let data = try await decode(Home.self, kind.map { "browse/" + $0 } ?? "home")
            rails = (data.hero.map { [Rail(title: "Featured", items: $0)] } ?? []) + (data.rails ?? [])
            if rails.isEmpty { message = "No catalog rows were returned." }
        }
    }
    func loadProfiles() async {
        await perform {
            profiles = try await decode(Profiles.self, "profiles").profiles
            if profiles.count == 1 { profile = profiles.first }
        }
    }
    func loadLive() async { await perform { channels = try await decode(Live.self, "live").channels } }
    func search(_ query: String) async { await perform { results = try await decode(SearchReply.self, "search", query: [URLQueryItem(name:"q",value:query)]).items } }
    func loadLibrary() async { await perform { library = try await decode(LibraryReply.self, "library").items.map(\.title) } }
    func loadRecent() async { await perform { recent = try await decode(ContinueReply.self, "continue-watching").items.map(\.title) } }
    func play(_ title: Title, season: Int? = nil, episode: Int? = nil) async {
        await perform {
            guard session != nil else { throw ServiceError.missingSession }
            if profile == nil {
                profiles = try await decode(Profiles.self, "profiles").profiles
                if profiles.count == 1 { profile = profiles.first }
            }
            guard profile != nil else { throw ServiceError.missingProfile }
            var refreshedBeforePlayback = false
            if let remaining = session?.remainingSeconds(), remaining <= 60 {
                try await refreshSession()
                refreshedBeforePlayback = true
            }
            if refreshedBeforePlayback, let remaining = session?.remainingSeconds(), remaining <= 0 {
                throw ServiceError.http(401, "Refreshed session already expired; sign out and relink, then verify the Apple TV clock")
            }
            var body: [String: Any] = ["tmdbId":title.id,"mediaType":title.type]
            if let season { body["season"] = season }; if let episode { body["episode"] = episode }
            let data = try await request("play", method:"POST", body:body, retry: !refreshedBeforePlayback)
            let root = try JSONSerialization.jsonObject(with:data)
            guard let url = mediaURL(root) else { throw ServiceError.noMedia }
            player = AVPlayer(url:url)
        }
    }
    private func mediaURL(_ value: Any) -> URL? {
        if let obj = value as? [String: Any] {
            for key in ["url","streamUrl","playbackUrl"] {
                if let str = obj[key] as? String, let url = URL(string:str), url.scheme == "https",
                   ["m3u8","mp4","mov"].contains(url.pathExtension.lowercased()) { return url }
            }
            for key in ["streams","playback","sources","stream"] {
                if let val = obj[key], let url = mediaURL(val) { return url }
            }
        } else if let list = value as? [Any] {
            for item in list { if let url = mediaURL(item) { return url } }
        }
        return nil
    }
}
@main struct WatchedTV: App {
    @StateObject private var model = Model()
    var body: some Scene { WindowGroup { Root().environmentObject(model) } }
}
struct Root: View {
    @EnvironmentObject var m: Model
    @State var section = "Home"
    @State var query = ""
    @State var selection: Title?
    @State var channel: Channel?
    let tabs = ["Home","Movies","Shows","Anime","Live TV","Search","My List","Continue Watching","Profiles","Account"]
    var body: some View {
        NavigationStack {
            VStack(alignment:.leading, spacing:20) {
                HStack {
                    Text("watched").font(.system(size:48,weight:.bold))
                    Spacer()
                    Text("tvOS preview 0.5").foregroundStyle(.secondary)
                    Button(m.session == nil ? "Sign In" : (m.profile?.name ?? "Choose Profile")) { section = m.session == nil ? "Account" : "Profiles" }
                        .buttonStyle(.borderedProminent)
                }
                ScrollView(.horizontal) {
                    HStack(spacing:16) {
                        ForEach(tabs,id:\.self) { tab in
                            Button(tab) { section = tab }.buttonStyle(.bordered)
                                .tint(section == tab ? .cyan : .gray)
                        }
                    }.padding(.vertical,12)
                }
                if m.busy { ProgressView() }
                if !m.message.isEmpty { Text(m.message).font(.callout).foregroundStyle(.orange) }
                ScrollView {
                    VStack(alignment:.leading,spacing:30) {
                        switch section {
                        case "Account":
                            AccountPanel()
                                .frame(maxWidth: .infinity, alignment: .leading)
                        case "Profiles":
                            if m.session == nil { AccountPanel() }
                            ForEach(m.profiles) { p in Button(p.name + (p.id == m.profile?.id ? " ✓" : "")) { m.profile = p; section = "Home" } }
                        case "Search":
                            HStack { TextField("Search movies and shows",text:$query).onSubmit { Task { await m.search(query) } }; Button("Search") { Task { await m.search(query) } } }
                            shelf("Results",m.results)
                        case "Live TV":
                            LazyVGrid(columns:[GridItem(.adaptive(minimum:280),spacing:25)],spacing:25) {
                                ForEach(m.channels) { ch in Button { channel = ch } label: { VStack { artwork(ch.logo,width:220,height:100); Text(ch.name).lineLimit(1) }.frame(width:240) } }
                            }
                        case "My List": shelf(section,m.library)
                        case "Continue Watching": shelf(section,m.recent)
                        default:
                            ForEach(Array(m.rails.enumerated()),id:\.offset) { _, r in shelf(r.title,r.items) }
                        }
                    }.padding(18)
                }
            }.padding(48)
            .task { if m.session != nil { await m.loadProfiles() } }
            .task(id: section) {
                switch section {
                case "Home": await m.loadHome()
                case "Movies": await m.loadHome("movies")
                case "Shows": await m.loadHome("shows")
                case "Anime": await m.loadHome("anime")
                case "Live TV": await m.loadLive()
                case "Profiles": if m.session != nil { await m.loadProfiles() }
                case "My List": if m.session != nil { await m.loadLibrary() }
                case "Continue Watching": if m.session != nil { await m.loadRecent() }
                default: break
                }
            }
            .sheet(item:$selection) { item in TitleScreen(item:item).environmentObject(m) }
            .sheet(item:$channel) { ch in ChannelScreen(ch:ch).environmentObject(m) }
        }
        .fullScreenCover(isPresented:Binding(get:{m.player != nil},set:{if !$0 { m.player?.pause(); m.player = nil }})) {
            if let player = m.player {
                VideoPlayer(player:player).ignoresSafeArea().onAppear { player.play() }.onDisappear { player.pause() }
            }
        }
    }
    func shelf(_ name: String,_ items: [Title]) -> some View {
        VStack(alignment:.leading,spacing:12) {
            Text(name).font(.title2.bold())
            ScrollView(.horizontal) {
                HStack(spacing:28) {
                    ForEach(Array(items.enumerated()),id:\.offset) { _, item in
                        Button { selection = item } label: {
                            VStack(alignment:.leading) {
                                artwork(item.poster,width:180,height:270)
                                Text(item.title).lineLimit(1).frame(width:180,alignment:.leading)
                            }
                        }.buttonStyle(.plain)
                    }
                }.padding(12)
            }
        }
    }
}
@ViewBuilder func artwork(_ value:String?,width:CGFloat,height:CGFloat) -> some View {
    let url = value.flatMap { URL(string:$0,relativeTo:host)?.absoluteURL }
    AsyncImage(url:url) { image in image.resizable().scaledToFit() } placeholder: {
        RoundedRectangle(cornerRadius:10).fill(.gray.opacity(0.3)).overlay(Image(systemName:"film").font(.title))
    }.frame(width:width,height:height).clipped()
}
struct AccountPanel: View {
    @EnvironmentObject var m: Model
    var body: some View {
        VStack(alignment: .leading, spacing: 22) {
            if m.session == nil {
                Text("Sign in to Watched").font(.title.bold())
                Text("Use your existing Watched account. Authorize this Apple TV on your phone or computer.")
                    .font(.callout)
                if let p = m.pairing {
                    Text("Visit watched.cx/link and enter this code")
                    Text(p.code).font(.system(size: 86, weight: .bold, design: .monospaced))
                        .foregroundStyle(.cyan)
                    Button("Cancel linking") { m.cancelPair() }.buttonStyle(.bordered)
                } else {
                    Button(m.pairingBusy ? "Requesting code…" : "Sign In / Get Link Code") {
                        m.startPair()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(m.pairingBusy)
                    if m.pairingBusy {
                        Button("Cancel") { m.cancelPair() }.buttonStyle(.bordered)
                    }
                }
            } else {
                Text("Account linked").font(.title.bold())
                if let p = m.profile { Text("Profile: " + p.name) }
                else { Text("Select your profile before playback.") }
                ForEach(m.profiles) { p in Button(p.name) { m.profile = p }.buttonStyle(.bordered) }
                Button("Reload profiles") { Task { await m.loadProfiles() } }.buttonStyle(.bordered)
                if !m.message.isEmpty { Text(m.message).foregroundStyle(.orange) }
                Text("If playback still requests sign-in, sign out and link again.").font(.callout)
                Button("Sign Out") { Task { await m.signOut() } }.buttonStyle(.borderedProminent)
            }
            if m.pairingBusy { ProgressView() }
            if !m.pairingMessage.isEmpty {
                Text(m.pairingMessage).font(.callout).foregroundStyle(.secondary)
            }
        }
        .padding(28)
        .focusSection()
    }
}
struct TitleScreen: View {
    @EnvironmentObject var m:Model
    let item:Title
    @State var detail:Detail?
    @State var episodes:[Episode] = []
    @State var chosen:Int?
    @State var error = ""
    var body:some View {
        ScrollView {
            VStack(alignment:.leading,spacing:24) {
                HStack(alignment:.top,spacing:40) {
                    artwork(item.poster,width:300,height:450)
                    VStack(alignment:.leading,spacing:20) {
                        Text(item.title).font(.largeTitle.bold())
                        Text(detail?.title.overview ?? item.overview ?? "")
                        if m.session == nil {
                            AccountPanel()
                        } else if item.type == "movie" {
                            Button("Play") { Task { await m.play(item) } }
                        }
                        if let seasons = detail?.seasons {
                            HStack { ForEach(seasons) { s in Button(s.name ?? "Season \(s.number)") { chosen = s.number; Task { await load(s.number) } } } }
                        }
                        if m.session != nil { ForEach(episodes) { ep in Button("Episode \(ep.number)  " + (ep.title ?? "")) { Task { await m.play(item,season:chosen,episode:ep.number) } } } }
                        if !error.isEmpty { Text(error).foregroundStyle(.orange) }
                        if !m.message.isEmpty { Text(m.message).foregroundStyle(.orange) }
                    }
                }
            }.padding(60)
        }.task {
            do { detail = try await m.decode(Detail.self,"title/\(item.type)/\(item.id)") }
            catch { self.error = error.localizedDescription }
        }
    }
    func load(_ s:Int) async {
        do { episodes = try await m.decode(SeasonPage.self,"title/tv/\(item.id)/season/\(s)",query:[URLQueryItem(name:"page",value:"1")]).episodes }
        catch { self.error = error.localizedDescription }
    }
}
struct ChannelScreen:View {
    @EnvironmentObject var m:Model
    let ch:Channel
    @State var sources:[Source] = []
    @State var error = ""
    var body:some View {
        VStack(spacing:24) {
            if m.session == nil { AccountPanel() }
            Text(ch.name).font(.largeTitle)
            artwork(ch.logo,width:300,height:150)
            Text(ch.category ?? "")
            ForEach(Array(sources.enumerated()),id:\.offset) { _, s in Text(s.label) }
            Text("Live source playback requires a supported tvOS stream URL. This preview lists available sources only.").font(.callout)
            if !error.isEmpty { Text(error).foregroundStyle(.orange) }
        }.padding(48).task {
            do { sources = try await m.decode(Sources.self,"live/sources",query:[URLQueryItem(name:"ch",value:ch.key)]).sources }
            catch { self.error = error.localizedDescription }
        }
    }
}

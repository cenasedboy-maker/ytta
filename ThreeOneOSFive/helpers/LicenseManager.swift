import Combine
import Foundation
import Security

@MainActor
final class LicenseManager: ObservableObject {
    static let accessKey = "CHECKONETRUE"

    @Published private(set) var expirationDate: Date?
    @Published private(set) var isActive = false
    @Published private(set) var isBusy = false
    @Published private(set) var message: String?
    @Published var rememberKey = true
    @Published var licenseDuration: String? = nil // "1d" "7d" "15d" "30d" "lifetime"
    @Published var deviceLimit: Int? = nil // nil = unlimited
    @Published var deviceCount: Int = 0

    private let service = "com.LYXRO.external-ios.activation"
    private let keyAccount = "license-key"
    private var lastAttemptAt: Date?
    private var installDate: Date?

    init() {
        isActive = hasRememberedKey
        installDate = UserDefaults.standard.object(forKey: "install_date") as? Date
        loadDeviceCount()
    }


    var hasRememberedKey: Bool {
        !(string(for: keyAccount) ?? "").isEmpty
    }

    func beginLaunchSession() {
        isActive = hasRememberedKey && isValid()
        message = isActive ? "Ready to use" : "Key required — enter your access key"
        if isActive {
            updateDeviceCount(sameDay: true)
        }
    }

    func activate(key: String, duration: String? = nil, deviceLimit: Int? = nil) {
        let trimmed = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isBusy else { return }
        if let lastAttemptAt, Date().timeIntervalSince(lastAttemptAt) < 1 {
            message = "Please wait a moment before trying again"
            return
        }
        lastAttemptAt = Date()
        isBusy = true
        message = "Checking access key…"

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.isBusy = false
            
            if self.rememberKey { self.save(trimmed, for: self.keyAccount) }
            self.isActive = true
            self.licenseDuration = duration
            self.deviceLimit = deviceLimit
            self.message = "Activated successfully"
            
            // Set expiration
            self.setExpiration()
            // Reset device count for new license
            self.deviceCount = 0
            UserDefaults.standard.set(Date(), forKey: "install_date")
        }
    }

    func rememberedKey() -> String? { string(for: keyAccount) }

    func refresh() {
        isActive = hasRememberedKey && isValid()
        message = isActive ? "Ready to use" : "Key required — enter your access key"
    }

    func deactivate() {
        delete(keyAccount)
        isActive = false
        licenseDuration = nil
        deviceLimit = nil
        deviceCount = 0
        message = "Activation removed from this device"
    }

    private func isValid() -> Bool {
        guard let expirationDate = expirationDate else { return true } // no expiry set = valid
        return Date() < expirationDate
    }

    private func setExpiration() {
        let calendar = Calendar.current
        switch licenseDuration {
        case "1d":
            expirationDate = calendar.date(byAdding: .day, value: 1, to: Date())
        case "7d":
            expirationDate = calendar.date(byAdding: .day, value: 7, to: Date())
        case "15d":
            expirationDate = calendar.date(byAdding: .day, value: 15, to: Date())
        case "30d":
            expirationDate = calendar.date(byAdding: .day, value: 30, to: Date())
        case "lifetime":
            expirationDate = nil // never expires
        default:
            expirationDate = nil
        }
    }

    private func loadDeviceCount() {
        deviceCount = UserDefaults.standard.integer(forKey: "device_count")
    }

    func updateDeviceCount(sameDay: Bool = false) {
        let today = calendarStartOfDay(Date())
        let lastSaved = calendarStartOfDay(UserDefaults.standard.object(forKey: "last_count_date") as? Date ?? Date())
        
        if sameDay || today > lastSaved {
            deviceCount += 1
            UserDefaults.standard.set(deviceCount, forKey: "device_count")
            UserDefaults.standard.set(today, forKey: "last_count_date")
            
            if let limit = deviceLimit, deviceCount > limit {
                // Exceeded device limit
                isActive = false
                licenseDuration = nil
                deviceLimit = nil
                deviceCount = 0
                message = "Device limit exceeded — remove a device or upgrade license"
            }
        }
    }

    private func calendarStartOfDay(_ date: Date) -> Date {
        return Calendar.current.startOfDay(for: date)
    }

    private func string(for account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func save(_ value: String, for account: String) {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(base as CFDictionary)
        var item = base
        item[kSecValueData as String] = Data(value.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(item as CFDictionary, nil)
    }

    private func delete(_ account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}

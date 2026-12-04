// service.swift: Tangent's background jobs, registered by the app itself.
//
//   tangent-sensor service status                  # {"sensor": "enabled", "watch": "notRegistered", "app": ...}
//   tangent-sensor service register JOB...         # sensor | watch | app
//   tangent-sensor service unregister JOB...
//   tangent-sensor service settings                # opens System Settings at Login Items
//
// The jobs are the three in the bundle (Contents/Library/LaunchDaemons and
// LaunchAgents, from jobs/): the sensor, which runs as root; the watch, which
// is `tangent watch mac`; and the menu bar. macOS starts each at login from
// then on, and lists them under Login Items as Tangent's. Their names are the
// app's own with a word added, and none that a tangent from before the app
// registered its jobs gave its: macOS keeps what it knew of a job by its
// name, and a new job of an old name is taken for the old one and goes when
// macOS forgets that one. Nothing is written
// outside the bundle, and nothing asks for a password: the person approves
// the sensor once, with a switch in System Settings, and until they have a
// job is `requiresApproval`.
//
// Only the app may ask this of macOS, for its own bundle, which is why it is
// here and not in `tangent`: `tangent up` runs this.

import Foundation
import ServiceManagement

private let jobs: [(name: String, service: SMAppService)] = [
    ("sensor", SMAppService.daemon(plistName: "com.ethanblackburn.tangent.sensor.daemon.plist")),
    ("watch", SMAppService.agent(plistName: "com.ethanblackburn.tangent.sensor.watch.plist")),
    ("app", SMAppService.agent(plistName: "com.ethanblackburn.tangent.sensor.menubar.plist")),
]

private func said(_ status: SMAppService.Status) -> String {
    switch status {
    case .notRegistered: return "notRegistered"
    case .enabled: return "enabled"
    case .requiresApproval: return "requiresApproval"
    case .notFound: return "notFound"
    @unknown default: return "unknown"
    }
}

/// Every job's status, as one line of JSON.
private func printStatus() {
    let all = Dictionary(uniqueKeysWithValues: jobs.map { ($0.name, said($0.service.status)) })
    let data = try! JSONSerialization.data(withJSONObject: all, options: [.sortedKeys])
    print(String(decoding: data, as: UTF8.self))
}

/// Whether a job waits for its switch in System Settings: registered, and
/// not allowed to run until the person turns Tangent on under Login Items.
func jobsWaitForApproval() -> Bool {
    jobs.contains { $0.service.status == .requiresApproval }
}

/// Whether the sensor's job may run: it is registered, and that switch is on.
func sensorIsOn() -> Bool {
    jobs.first { $0.name == "sensor" }?.service.status == .enabled
}

/// Opens System Settings where that switch is.
func openLoginItems() {
    SMAppService.openSystemSettingsLoginItems()
}

/// Entrypoint for `tangent-sensor service`.
func runService() -> Never {
    let args = Array(CommandLine.arguments.dropFirst(2))
    guard let verb = args.first else { fail("service status | register JOB... | unregister JOB... | settings") }
    let named = args.dropFirst().map { name -> (name: String, service: SMAppService) in
        guard let job = jobs.first(where: { $0.name == name }) else { fail("no job is called \(name): sensor, watch, app") }
        return job
    }
    var failed = false
    switch verb {
    case "status": break
    case "settings": SMAppService.openSystemSettingsLoginItems()
    case "register":
        for job in named {
            do {
                try job.service.register()
            } catch {
                // A job that waits for its switch is not registered yet, and is
                // not an error: the status says so, and `tangent up` waits.
                if job.service.status != .requiresApproval && job.service.status != .enabled {
                    warn("registering \(job.name): \(error.localizedDescription)")
                    failed = true
                }
            }
        }
    case "unregister":
        for job in named where job.service.status != .notRegistered && job.service.status != .notFound {
            do {
                try job.service.unregister()
            } catch {
                warn("unregistering \(job.name): \(error.localizedDescription)")
                failed = true
            }
        }
    default: fail("service status | register JOB... | unregister JOB... | settings")
    }
    printStatus()
    exit(failed ? 1 : 0)
}

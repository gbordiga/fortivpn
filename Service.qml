import QtQuick
import Quickshell.Io
import "Model.js" as Model

Item {
  id: root

  readonly property string pluginDir: decodeURIComponent(String(Qt.resolvedUrl(".")).replace(/^file:\/\//, "")).replace(/\/$/, "")
  readonly property string helperPath: pluginDir + "/fortivpn-ctl.py"

  property var settings: ({})
  property bool panelOpen: false

  property bool installed: false
  property bool nmcliInstalled: false
  property bool openconnectInstalled: false
  property bool connected: false
  property string connection: ""
  property string gateway: ""
  property string device: ""
  property string virtualIp: ""
  property string virtualIp6: ""
  property string dns: ""
  property string dnsSuffix: ""
  property string routes: ""
  property int connectedSeconds: 0
  property real sentBytes: 0
  property real recvBytes: 0
  property var profiles: []
  property string lastError: ""
  property string statusText: "Checking…"  // i18n: ignore
  property bool refreshing: false
  property bool connecting: false
  property bool saving: false
  property bool probing: false
  property bool statusReady: false
  property bool statusOk: false
  property bool lastErrorSticky: false

  property bool loginActive: false
  property bool browserLogin: false
  property var browserApprovalNumbers: []
  property string loginInfo: ""
  property string loginKind: ""
  property string loginPrompt: ""
  property bool loginSecret: false

  property string probedSha256: ""
  property string probedSubject: ""
  property string probedIssuer: ""
  property string probedNotAfter: ""

  property int _desired: -1
  readonly property bool active: _desired === -1 ? connected : (_desired === 1)
  readonly property int refreshIntervalSec: intSetting("refreshIntervalSec", 15, 5, 3600)
  readonly property bool busy: actionProcess.running || saveProcess.running || loginProcess.running || connecting

  property string _statusOutput: ""
  property string _actionOutput: ""
  property string _saveOutput: ""
  property string _savePayload: ""
  property string _saveKind: ""
  property string _probeOutput: ""
  property string _probePayload: ""
  property bool _saveSettled: false
  property bool _loginSettled: false
  property string _copyPayload: ""

  signal saveFinished(bool ok, string kind)
  signal probeFinished(bool ok)
  signal copied(bool ok)

  function setting(name, fallback) {
    var value = settings ? settings[name] : undefined
    return value === undefined || value === null ? fallback : value
  }

  function intSetting(name, fallback, min, max) {
    var n = parseInt(String(setting(name, fallback)), 10)
    if (!isFinite(n)) n = fallback
    if (n < min) n = min
    if (n > max) n = max
    return n
  }

  function helperCommand(args) {
    return ["python3", "-I", helperPath].concat(args)
  }

  function showActionError(message) {
    lastError = Model.plainText(message, 200)
    lastErrorSticky = lastError !== ""
  }

  function clearActionError() {
    lastErrorSticky = false
    lastError = ""
  }

  function clearProbe() {
    probedSha256 = ""
    probedSubject = ""
    probedIssuer = ""
    probedNotAfter = ""
  }

  function cancelProbe() {
    probeWatchdog.stop()
    if (probeProcess.running) probeProcess.running = false
    probing = false
    clearProbe()
  }

  function refresh() {
    if (statusProcess.running) return
    _statusOutput = ""
    refreshing = true
    pollWatchdog.restart()
    statusProcess.command = helperCommand(["status"])
    statusProcess.running = true
  }

  function applyStatus(raw) {
    var parsed
    try {
      parsed = JSON.parse(String(raw || ""))
    } catch (error) {
      statusReady = true
      statusOk = false
      if (!lastErrorSticky) lastError = "Status error"
      statusText = "Status error"
      return
    }
    statusReady = true
    statusOk = true
    installed = parsed.installed === true
    nmcliInstalled = parsed.nmcliInstalled === true
    openconnectInstalled = parsed.openconnectInstalled === true
    connected = parsed.connected === true
    if (_desired !== -1 && connected === (_desired === 1)) {
      _desired = -1
      connecting = false
    }
    connection = Model.plainText(parsed.connection, 64)
    gateway = Model.plainText(parsed.gateway, 128)
    device = Model.plainText(parsed.device, 32)
    virtualIp = Model.plainText(parsed.virtualIp, 64)
    virtualIp6 = Model.plainText(parsed.virtualIp6, 80)
    dns = Model.plainText(parsed.dns, 128)
    dnsSuffix = Model.plainText(parsed.dnsSuffix, 128)
    routes = Model.plainText(parsed.routes, 200)
    connectedSeconds = Math.max(0, parseInt(String(parsed.connectedSeconds || 0), 10) || 0)
    sentBytes = Math.max(0, Number(parsed.sentBytes || 0) || 0)
    recvBytes = Math.max(0, Number(parsed.recvBytes || 0) || 0)
    profiles = Array.isArray(parsed.profiles) ? parsed.profiles.slice(0, 32) : []
    if (!lastErrorSticky) lastError = Model.plainText(parsed.error, 200)
    if (!installed) statusText = "Not installed"
    else if (connected) statusText = connection !== "" ? ("Connected to " + connection) : "Connected"
    else statusText = "Disconnected"
  }

  function safeName(name) {
    return /^[A-Za-z0-9._-]{1,64}$/.test(String(name || ""))
  }

  function connectProfile(name) {
    if (!installed || connecting || loginProcess.running || actionProcess.running) return
    if (!safeName(name)) {
      showActionError("Unsafe connection name")
      return
    }
    if (connected) {
      showActionError("Disconnect FortiVPN before starting another connection")
      return
    }
    loginCancelWatchdog.stop()
    settleTimer.stop()
    connecting = true
    _desired = -1
    browserLogin = profiles.some(function(profile) {
      return profile && profile.name === name && profile.authMode === "saml"
    })
    browserApprovalNumbers = []
    loginActive = true
    loginInfo = ""
    loginKind = ""
    loginPrompt = ""
    loginSecret = false
    _loginSettled = false
    clearActionError()
    loginProcess.stdinEnabled = true
    loginProcess.command = helperCommand(["connect-session", String(name)])
    loginProcess.running = true
  }

  function answerLogin(value) {
    if (!loginProcess.running || loginKind === "") return
    loginProcess.write(JSON.stringify({ answer: String(value || "") }) + "\n")
    loginKind = ""
    loginPrompt = ""
    loginSecret = false
  }

  function approveBrowser(number) {
    if (!loginProcess.running || !browserApprovalNumbers.includes(number)) return
    loginProcess.write(JSON.stringify({ approveBrowser: number }) + "\n")
    browserApprovalNumbers = []
    loginInfo = ""
  }

  function cancelLogin() {
    settleTimer.stop()
    loginActive = false
    browserLogin = false
    browserApprovalNumbers = []
    connecting = false
    _desired = -1
    loginInfo = ""
    loginKind = ""
    loginPrompt = ""
    loginSecret = false
    if (!loginProcess.running) {
      loginCancelWatchdog.stop()
      delayedRefresh.restart()
      return
    }
    _loginSettled = true
    loginProcess.write(JSON.stringify({ cancel: true }) + "\n")
    loginCancelWatchdog.restart()
  }

  function handleLoginLine(line) {
    if (_loginSettled) return
    var parsed = null
    try { parsed = JSON.parse(String(line || "")) } catch (error) { parsed = null }
    if (!parsed) return
    if (parsed.event === "browser") {
      browserLogin = true
      loginInfo = "browser"
      loginActive = true
    } else if (parsed.event === "browserApproval" && loginInfo === "browser") {
      const numbers = Array.isArray(parsed.numbers) ? parsed.numbers : []
      browserApprovalNumbers = numbers.slice(0, 16).filter(function(number) {
        return typeof number === "string" && /^[0-9]{4}$/.test(number)
      })
    } else if (parsed.event === "status") {
      loginInfo = ""
    } else if (parsed.event === "prompt") {
      loginInfo = ""
      loginKind = String(parsed.kind || "")
      loginPrompt = Model.plainText(parsed.prompt, 180)
      loginSecret = parsed.secret === true
      loginActive = true
    } else if (parsed.event === "done") {
      finishLogin(parsed)
    }
  }

  function finishLogin(parsed) {
    if (_loginSettled) return
    _loginSettled = true
    loginCancelWatchdog.stop()
    loginActive = false
    browserLogin = false
    browserApprovalNumbers = []
    loginInfo = ""
    loginKind = ""
    loginPrompt = ""
    loginSecret = false
    if (parsed && parsed.ok === true) {
      clearActionError()
      _desired = 1
      connecting = true
      settleTimer.ticks = 0
      settleTimer.restart()
    } else {
      settleTimer.stop()
      _desired = -1
      connecting = false
      showActionError((parsed && parsed.message) || "Login failed")
    }
    delayedRefresh.restart()
  }

  function disconnectVpn() {
    if (!installed || actionProcess.running) return
    if (loginProcess.running) cancelLogin()
    connecting = false
    _desired = 0
    clearActionError()
    _actionOutput = ""
    actionProcess.command = helperCommand(connection !== "" ? ["disconnect", connection] : ["disconnect"])
    actionProcess.running = true
    settleTimer.ticks = 0
    settleTimer.restart()
  }

  function toggle() {
    if (!installed) return
    if (loginActive || connecting || loginProcess.running) {
      cancelLogin()
      return
    }
    if (busy) return
    if (active) {
      disconnectVpn()
      return
    }
    if (profiles.length === 1 && profiles[0] && profiles[0].safe) {
      connectProfile(profiles[0].name)
    }
  }

  function startSave(kind, args, payload) {
    if (saveProcess.running) return
    if (!statusReady) {
      refresh()
      showActionError("Still checking NetworkManager")
      saveFinished(false, kind)
      return
    }
    if (!installed) {
      showActionError(lastError || "networkmanager-openconnect is not installed")
      saveFinished(false, kind)
      return
    }
    saving = true
    clearActionError()
    _saveSettled = false
    _saveKind = kind
    _saveOutput = ""
    _savePayload = payload ? JSON.stringify(payload) : ""
    saveProcess.stdinEnabled = !!payload
    saveProcess.command = helperCommand(args)
    saveProcess.running = true
    saveWatchdog.restart()
  }

  function addProfile(fields) {
    startSave("add", ["add"], fields || {})
  }

  function editProfile(fields) {
    startSave("edit", ["edit"], fields || {})
  }

  function deleteProfile(name) {
    if (!safeName(name)) {
      showActionError("Unsafe connection name")
      return
    }
    startSave("delete", ["delete", String(name)], null)
  }

  function cancelSave() {
    saveWatchdog.stop()
    _saveSettled = true
    if (saveProcess.running) saveProcess.running = false
    saving = false
  }

  function copyText(value) {
    var text = String(value || "")
    if (text === "" || copyProcess.running) return false
    _copyPayload = text
    copyProcess.stdinEnabled = true
    copyProcess.command = ["wl-copy"]
    copyProcess.running = true
    return true
  }

  function probeCert(gatewayValue) {
    if (probeProcess.running) return
    clearProbe()
    clearActionError()
    probing = true
    _probeOutput = ""
    _probePayload = JSON.stringify({ gateway: String(gatewayValue || "") })
    probeProcess.stdinEnabled = true
    probeProcess.command = helperCommand(["probe-cert"])
    probeProcess.running = true
    probeWatchdog.restart()
  }

  Timer {
    id: refreshTimer
    interval: root.refreshIntervalSec * 1000
    repeat: true
    running: true
    triggeredOnStart: true
    onTriggered: root.refresh()
  }

  Timer {
    interval: 2000
    repeat: true
    running: root.panelOpen || root.connecting || root._desired !== -1
    onTriggered: root.refresh()
  }

  Timer {
    id: pollWatchdog
    interval: 12000
    repeat: false
    onTriggered: {
      if (statusProcess.running) statusProcess.running = false
    }
  }

  Timer {
    id: settleTimer
    property int ticks: 0
    interval: 1500
    repeat: true
    running: false
    onTriggered: {
      settleTimer.ticks += 1
      root.refresh()
      if (settleTimer.ticks >= 8) {
        settleTimer.ticks = 0
        settleTimer.running = false
        root._desired = -1
        root.connecting = false
      }
    }
  }

  Timer {
    id: loginCancelWatchdog
    interval: 3000
    repeat: false
    onTriggered: {
      if (loginProcess.running) loginProcess.running = false
      delayedRefresh.restart()
    }
  }

  Timer {
    id: saveWatchdog
    interval: 20000
    repeat: false
    onTriggered: {
      if (!saveProcess.running || root._saveSettled) return
      root._saveSettled = true
      saveProcess.running = false
      root.saving = false
      root.showActionError("Saving the connection timed out")
      root.saveFinished(false, root._saveKind)
    }
  }

  Timer {
    id: probeWatchdog
    interval: 12000
    repeat: false
    onTriggered: {
      if (!probeProcess.running) return
      probeProcess.running = false
      root.probing = false
      root.clearProbe()
      root.showActionError("Could not inspect the server certificate")
      root.probeFinished(false)
    }
  }

  Timer {
    id: delayedRefresh
    interval: 700
    repeat: false
    onTriggered: root.refresh()
  }

  Process {
    id: statusProcess
    running: false
    command: []
    stdout: StdioCollector { id: statusStdout; waitForEnd: true; onStreamFinished: root._statusOutput = text }
    onExited: function(exitCode) {
      root.refreshing = false
      pollWatchdog.stop()
      var stdout = String(statusStdout.text || root._statusOutput || "")
      if (exitCode === 0) root.applyStatus(stdout)
      else {
        root.statusReady = true
        root.statusOk = false
        if (!root.lastErrorSticky) root.lastError = Model.plainText(stdout || "Status error", 200)
      }
    }
  }

  Process {
    id: actionProcess
    running: false
    command: []
    stdout: StdioCollector { id: actionStdout; waitForEnd: true; onStreamFinished: root._actionOutput = text }
    onExited: function(exitCode) {
      var stdout = String(actionStdout.text || root._actionOutput || "")
      var parsed = null
      try { parsed = JSON.parse(stdout) } catch (error) { parsed = null }
      if (exitCode !== 0 || !parsed || parsed.ok !== true) {
        root._desired = -1
        root.connecting = false
        root.showActionError((parsed && parsed.message) || stdout || "Disconnect failed")
      }
      delayedRefresh.restart()
    }
  }

  Process {
    id: saveProcess
    running: false
    command: []
    stdinEnabled: false
    stdout: StdioCollector { id: saveStdout; waitForEnd: true; onStreamFinished: root._saveOutput = text }
    onStarted: {
      if (root._savePayload !== "") {
        write(root._savePayload + "\n")
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      saveWatchdog.stop()
      root.saving = false
      if (root._saveSettled) {
        root._saveSettled = false
        return
      }
      root._saveSettled = true
      var stdout = String(saveStdout.text || root._saveOutput || "")
      var parsed = null
      try { parsed = JSON.parse(stdout) } catch (error) { parsed = null }
      if (parsed && parsed.ok === true) {
        root.clearActionError()
        root.saveFinished(true, root._saveKind)
      } else {
        root.showActionError((parsed && parsed.message) || stdout || "Could not add the connection")
        root.saveFinished(false, root._saveKind)
      }
      delayedRefresh.restart()
    }
  }

  Process {
    id: probeProcess
    running: false
    command: []
    stdinEnabled: true
    stdout: StdioCollector { id: probeStdout; waitForEnd: true; onStreamFinished: root._probeOutput = text }
    onStarted: {
      write(root._probePayload + "\n")
      stdinEnabled = false
    }
    onExited: function(exitCode) {
      probeWatchdog.stop()
      root.probing = false
      var stdout = String(probeStdout.text || root._probeOutput || "")
      var parsed = null
      try { parsed = JSON.parse(stdout) } catch (error) { parsed = null }
      if (exitCode === 0 && parsed && parsed.ok === true) {
        root.probedSha256 = Model.plainText(parsed.sha256, 80)
        root.probedSubject = Model.plainText(parsed.subject, 120)
        root.probedIssuer = Model.plainText(parsed.issuer, 120)
        root.probedNotAfter = Model.plainText(parsed.notAfter, 60)
        root.probeFinished(true)
      } else {
        root.clearProbe()
        root.showActionError((parsed && parsed.message) || "Could not inspect the server certificate")
        root.probeFinished(false)
      }
    }
  }

  Process {
    id: loginProcess
    running: false
    command: []
    stdinEnabled: true
    stdout: SplitParser { onRead: function(line) { root.handleLoginLine(line) } }
    onExited: function(exitCode) {
      loginCancelWatchdog.stop()
      if (root._loginSettled) {
        root._loginSettled = false
        delayedRefresh.restart()
        return
      }
      if (root.loginActive || root.connecting) {
        root.finishLogin({ ok: exitCode === 0 && root.connected, message: exitCode === 0 ? "Connected" : "Login failed" })
      }
    }
  }

  Process {
    id: copyProcess
    running: false
    command: []
    stdinEnabled: true
    onStarted: {
      write(root._copyPayload)
      stdinEnabled = false
    }
    onExited: function(exitCode) {
      root._copyPayload = ""
      root.copied(exitCode === 0)
    }
  }
}

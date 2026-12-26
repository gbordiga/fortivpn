.pragma library

function plainText(value, limit) {
  var text = String(value === undefined || value === null ? "" : value)
  text = text.replace(/[\u0000-\u001f\u007f]+/g, " ")
  text = text.replace(/<[^>]*>/g, "")
  text = text.replace(/[<>]/g, "")
  text = text.replace(/\s+/g, " ").trim()
  if (limit && limit > 0 && text.length > limit)
    text = text.slice(0, limit - 1).trim() + "…"
  return text
}

function isValidSha256(value) {
  var text = String(value || "").replace(/[:\s]+/g, "").toLowerCase()
  return text === "" || /^[0-9a-f]{64}$/.test(text)
}

function shortFingerprint(value) {
  var text = String(value || "").replace(/[:\s]+/g, "").toLowerCase()
  if (text.length <= 20) return text
  return text.slice(0, 10) + "…" + text.slice(-8)
}

function formatDuration(seconds, fmtNum) {
  var total = Math.max(0, Math.floor(Number(seconds) || 0))
  var hours = Math.floor(total / 3600)
  var minutes = Math.floor((total % 3600) / 60)
  var secs = total % 60
  var pad = function(n) { return (n < 10 ? "0" : "") + String(n) }
  var num = typeof fmtNum === "function" ? fmtNum : function(n) { return String(n) }
  if (hours > 0) return num(hours) + ":" + pad(minutes) + ":" + pad(secs)
  return num(minutes) + ":" + pad(secs)
}

function formatBytes(bytes, fmtNum) {
  var n = Math.max(0, Number(bytes) || 0)
  if (!isFinite(n)) n = 0
  var units = ["B", "KB", "MB", "GB", "TB"]
  var idx = 0
  while (n >= 1024 && idx < units.length - 1) {
    n /= 1024
    idx += 1
  }
  var num = typeof fmtNum === "function" ? fmtNum : function(v, d) {
    return d === undefined ? String(v) : Number(v).toFixed(d)
  }
  var decimals = idx === 0 ? 0 : (n >= 100 ? 0 : 1)
  return num(n, decimals) + " " + units[idx]
}

function profileMeta(profile) {
  if (!profile) return ""
  var parts = []
  var gateway = plainText(profile.gateway, 96)
  if (gateway !== "") parts.push(gateway)
  if (profile.authMode === "saml") {
    parts.push("SSO")
  } else {
    var user = plainText(profile.username, 48)
    if (user !== "") parts.push(user)
  }
  var realm = plainText(profile.realm, 48)
  if (realm !== "") parts.push(realm)
  return parts.join(" · ")
}

function tooltip(snapshot, connectedLabel, disconnectedLabel) {
  if (!snapshot || snapshot.installed === false) return plainText(disconnectedLabel, 160)
  if (snapshot.connected) {
    var bits = [plainText(connectedLabel, 64)]
    if (snapshot.connection) bits.push(plainText(snapshot.connection, 64))
    if (snapshot.virtualIp) bits.push(plainText(snapshot.virtualIp, 64))
    return bits.join(" · ")
  }
  return plainText(disconnectedLabel, 160)
}

function errorKey(message) {
  var text = plainText(message, 200)
  if (text === "") return ""
  var exact = {
    "Status error": "error.status",
    "NetworkManager (nmcli) is not installed": "error.noNmcli",
    "NetworkManager is not running": "error.nmStopped",
    "networkmanager-openconnect is not installed": "error.noOpenconnect",
    "nmcli timed out": "error.nmcliTimeout",
    "Local SAML port 8020 is already in use": "error.samlPortBusy",
    "Browser SSO sign-in did not return a VPN session cookie": "error.samlFailed",
    "Could not open the browser": "error.browserOpen",
    "Browser SSO confirmation failed": "error.browserConfirm",
    "Server certificate does not match pinned SHA-256": "error.certMismatch",
    "Server certificate could not be verified": "error.certVerify",
    "Unsafe connection name": "error.unsafeName",
    "Connection name is required": "error.nameRequired",
    "Connection name must use letters, digits, ., _, or -": "error.unsafeName",
    "Gateway address is required": "error.gatewayRequired",
    "Invalid gateway address": "error.invalidGateway",
    "Username contains unsupported characters": "error.unsafeUser",
    "Realm contains unsupported characters": "error.unsafeRealm",
    "Invalid DNS search domains": "error.dnsSearch",
    "Invalid DNS priority": "error.dnsPriority",
    "Trusted certificate must be a 64-character SHA-256 hex digest": "error.invalidCert",
    "That connection name already exists": "error.exists",
    "That connection does not exist": "error.notFound",
    "Disconnect FortiVPN before starting another connection": "error.alreadyConnected",
    "Disconnect FortiVPN before adding a connection": "error.connectedAdd",
    "Disconnect FortiVPN before changing a connection": "error.connectedEdit",
    "Login timed out": "error.loginTimeout",
    "Login canceled": "error.loginCanceled",
    "Login failed": "error.loginFailed",
    "Login answer contains unsupported characters": "error.unsafeAnswer",
    "Disconnect failed": "error.disconnectFailed",
    "Could not add the connection": "error.addFailed",
    "Could not update the connection": "error.editFailed",
    "Could not delete the connection": "error.deleteFailed",
    "Could not inspect the server certificate": "error.probeFailed",
    "Saving the connection timed out": "error.saveTimeout",
    "Still checking NetworkManager": "error.stillChecking",
    "Unknown command": "error.unknownCommand"
  }
  return exact[text] || ""
}

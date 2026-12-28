pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

Panel {
  id: root
  moduleName: "io.github.gbordiga.forti-vpn-panel"
  ipcTarget: "io.github.gbordiga.forti-vpn-panel"
  manageIpc: false

  readonly property var loadedPanel: panel.loadedContent
  readonly property var panelFlick: loadedPanel ? loadedPanel.panelFlick : null
  readonly property var profileColumn: loadedPanel ? loadedPanel.profileColumn : null
  readonly property var addButton: loadedPanel ? loadedPanel.addButton : null
  readonly property var formError: loadedPanel ? loadedPanel.formError : null

  // Look-tool overrides: `omarchy agent look plugin ... --set preview=true --set previewActive=true`
  property bool preview: false
  property bool previewActive: false

  property string focusSection: "header"
  property int profileIndex: 0
  property string actionFocus: "edit"
  property bool cursorActive: false
  property bool formOpen: false
  property bool detailsOpen: false
  property string formMode: "add"
  property string formAuthMode: "password"
  property string formName: ""
  property string formGateway: ""
  property string formUsername: ""
  property string formRealm: ""
  property string formDnsSearch: ""
  property string formDnsPriority: ""
  property var formOriginalDns: ({ search: "", priority: "" })
  property string formTrustedCert: ""
  property bool deleteArmed: false
  property string loginAnswer: ""
  property bool installCopied: false

  readonly property bool installed: preview ? true : forti.installed
  readonly property bool active: preview ? previewActive : forti.active
  readonly property bool busy: preview ? false : forti.busy
  readonly property bool loginActive: preview ? false : forti.loginActive
  readonly property bool changesLocked: preview ? previewActive : forti.connected
  readonly property string connection: preview ? (previewActive ? "office" : "") : forti.connection
  readonly property string gateway: preview ? (previewActive ? "vpn.example.test:443" : "") : forti.gateway
  readonly property string device: preview ? (previewActive ? "vpn0" : "") : forti.device
  readonly property string virtualIp: preview ? (previewActive ? "10.8.0.12" : "") : forti.virtualIp
  readonly property string virtualIp6: preview ? "" : forti.virtualIp6
  readonly property string dns: preview ? (previewActive ? "10.8.0.1" : "") : forti.dns
  readonly property string dnsSuffix: preview ? (previewActive ? "office.example.test" : "") : forti.dnsSuffix
  readonly property string routes: preview ? (previewActive ? "10.8.0.0/24" : "") : forti.routes
  readonly property int connectedSeconds: preview ? (previewActive ? 754 : 0) : forti.connectedSeconds
  readonly property real sentBytes: preview ? (previewActive ? 1258291 : 0) : forti.sentBytes
  readonly property real recvBytes: preview ? (previewActive ? 8847360 : 0) : forti.recvBytes
  readonly property var profiles: preview ? [
    { name: "office", authMode: "saml", gateway: "vpn.example.test:443", username: "", realm: "corp", trustedCert: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", safe: true, active: previewActive }
  ] : forti.profiles

  readonly property var barHost: bar
  readonly property var styleFont: Style.font
  readonly property var styleSpacing: Style.spacing
  readonly property color foreground: barHost ? barHost.foreground : Commons.Color.foreground
  readonly property color urgent: barHost ? barHost.urgent : Commons.Color.urgent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property color iconColor: active ? foreground : dim
  readonly property color barIconColor: barForeground
  readonly property string fontFamily: barHost ? barHost.fontFamily : styleFont.family
  readonly property bool headerHasCursor: cursorActive && focusSection === "header" && installed
  readonly property bool detailsHasCursor: cursorActive && focusSection === "details" && active

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  readonly property string tooltipText: {
    if (!preview && !forti.statusReady) return Model.plainText(strings.t("title"), 64)
    if (!preview && !forti.statusOk) return Model.plainText(strings.t("error.status"), 160)
    if (!installed) return Model.plainText(strings.t("tooltip.missing"), 160)
    if ((forti.connecting || forti.loginActive) && !preview) return Model.plainText(strings.t("meta.connecting"), 160)
    return Model.tooltip({
      installed: installed,
      connected: active,
      connection: connection,
      virtualIp: virtualIp
    }, strings.t("tooltip.connected"), strings.t("tooltip.disconnected"))
  }

  readonly property string heroMeta: {
    if (!preview && !forti.statusReady) return Model.plainText(strings.t("meta.checking"), 120)
    if (!preview && !forti.statusOk) return Model.plainText(strings.t("error.status"), 120)
    if (!installed) return Model.plainText(strings.t("meta.missing"), 120)
    if ((forti.connecting || forti.loginActive) && !preview) return Model.plainText(strings.t("meta.connecting"), 120)
    if (active && connection !== "") return Model.plainText(strings.t("meta.connected").arg(Model.plainText(connection, 64)), 120)
    if (active) return Model.plainText(strings.t("meta.connectedSimple"), 120)
    return Model.plainText(strings.t("meta.disconnected"), 120)
  }

  readonly property string toggleHint: {
    if (forti.loginActive || forti.connecting) return Model.plainText(strings.t("toggle.cancel"), 120)
    return Model.plainText(active ? strings.t("toggle.disconnect") : strings.t("toggle.connect"), 120)
  }

  readonly property string translatedError: {
    var raw = preview ? "" : forti.lastError
    if (raw === "") return ""
    var key = Model.errorKey(raw)
    return Model.plainText(key !== "" ? strings.t(key) : raw, 200)
  }

  readonly property string missingInstallCommand: {
    var pkgs = []
    if (!forti.nmcliInstalled) pkgs.push("networkmanager")
    if (!forti.openconnectInstalled) pkgs.push("networkmanager-openconnect")
    return pkgs.length > 0 ? ("yay -S --needed " + pkgs.join(" ")) : ""
  }

  readonly property bool missingBackendVisible: !root.installed && !root.preview && forti.statusReady && forti.statusOk && !root.loginActive
  readonly property bool isMissingDependencyError: {
    var key = Model.errorKey(preview ? "" : forti.lastError)
    return key === "error.noNmcli" || key === "error.noOpenconnect"
  }

  readonly property bool probedCertMatchesInput: {
    if (forti.probedSha256 === "") return false
    var cleaned = String(formTrustedCert || "").replace(/[:\s]+/g, "").toLowerCase()
    return cleaned === forti.probedSha256.toLowerCase()
  }

  function cursorOrder() {
    if (!installed) return []
    var order = ["header", "add"]
    if (profiles.length > 0) {
      order.push("profiles")
      order.push("actions")
    }
    return order
  }

  function ensureCursor() {
    if (formOpen) return
    if (profiles.length === 0) {
      if (focusSection === "profiles" || focusSection === "actions") focusSection = "add"
      profileIndex = 0
    } else {
      if (profileIndex >= profiles.length) profileIndex = Math.max(0, profiles.length - 1)
      if (profileIndex < 0) profileIndex = 0
    }
    if (!active && focusSection === "details") focusSection = "header"
  }

  function moveCursor(dx, dy) {
    if (!installed || formOpen || loginActive) return
    var logicalDx = Commons.I18n.rightToLeft ? -dx : dx
    cursorActive = true
    ensureCursor()
    if (logicalDx !== 0) {
      if (focusSection === "actions") {
        if (logicalDx > 0 && actionFocus === "edit") actionFocus = "delete"
        else if (logicalDx < 0 && actionFocus === "delete") actionFocus = "edit"
        return
      }
      if (focusSection === "header" && logicalDx < 0 && active) {
        focusSection = "details"
        return
      }
      if (focusSection === "details" && logicalDx > 0) {
        focusSection = "header"
        return
      }
      return
    }
    if (dy === 0) return
    if (focusSection === "details") focusSection = "header"
    if (focusSection === "profiles") {
      if (dy < 0 && profileIndex === 0) {
        focusSection = "add"
        scrollCursorIntoView()
        return
      }
      if (dy > 0 && profileIndex >= profiles.length - 1) {
        focusSection = "actions"
        actionFocus = "edit"
        scrollCursorIntoView()
        return
      }
      profileIndex = Math.max(0, Math.min(profiles.length - 1, profileIndex + dy))
      scrollCursorIntoView()
      return
    }
    var order = cursorOrder()
    var current = order.indexOf(focusSection)
    if (current < 0) current = 0
    var next = Math.max(0, Math.min(order.length - 1, current + dy))
    focusSection = order[next]
    if (focusSection === "profiles" && order[current] !== "actions")
      profileIndex = dy > 0 ? 0 : Math.max(0, profiles.length - 1)
    if (focusSection === "actions") actionFocus = "edit"
    scrollCursorIntoView()
  }

  function setHeaderCursor() {
    cursorActive = true
    focusSection = "header"
    if (panelFlick) panelFlick.contentY = 0
  }

  function selectedProfile() {
    if (!profiles || profiles.length === 0) return null
    var idx = Math.max(0, Math.min(profileIndex, profiles.length - 1))
    return profiles[idx] || null
  }

  function connectSelected() {
    var profile = selectedProfile()
    if (!profile) {
      openForm()
      return
    }
    if (profile.active === true || (active && connection === String(profile.name || ""))) {
      forti.disconnectVpn()
      return
    }
    if (changesLocked) {
      forti.showActionError("Disconnect FortiVPN before starting another connection")
      return
    }
    if (profile.safe === false) {
      forti.showActionError("Unsafe connection name")
      return
    }
    if (!opened) open()
    forti.connectProfile(String(profile.name || ""))
  }

  function requestDelete() {
    var profile = selectedProfile()
    if (!profile) return
    if (changesLocked) {
      forti.showActionError("Disconnect FortiVPN before changing a connection")
      return
    }
    if (!deleteArmed) {
      deleteArmed = true
      return
    }
    deleteArmed = false
    forti.deleteProfile(String(profile.name || ""))
  }

  function activateCursor() {
    if (!installed) return
    if (formOpen) {
      submitForm()
      return
    }
    ensureCursor()
    if (focusSection === "header") toggleVpn()
    else if (focusSection === "details") detailsOpen = !detailsOpen
    else if (focusSection === "profiles") connectSelected()
    else if (focusSection === "actions" && actionFocus === "delete") requestDelete()
    else if (focusSection === "actions") openEdit(selectedProfile())
    else if (focusSection === "add") openForm()
  }

  function scrollItemIntoView(item) {
    if (!panelFlick || !item) return
    Qt.callLater(function() {
      if (!item || !panelFlick) return
      var margin = Style.space(6)
      var point = item.mapToItem(panelFlick.contentItem, 0, 0)
      var top = point.y
      var bottom = top + item.height
      var viewTop = panelFlick.contentY
      var viewBottom = viewTop + panelFlick.height
      var maxY = Math.max(0, panelFlick.contentHeight - panelFlick.height)
      if (top < viewTop + margin) panelFlick.contentY = Math.max(0, top - margin)
      else if (bottom > viewBottom - margin) panelFlick.contentY = Math.min(maxY, bottom + margin - panelFlick.height)
    })
  }

  function scrollCursorIntoView() {
    if ((focusSection === "profiles" || focusSection === "actions") && profileColumn && profileIndex >= 0 && profileIndex < profileColumn.children.length) {
      scrollItemIntoView(profileColumn.children[profileIndex])
    } else if (focusSection === "add") {
      scrollItemIntoView(addButton)
    }
  }

  function loginMessage() {
    if (forti.browserApprovalNumbers.length > 0) return strings.t("login.browserApprove")
    if (forti.loginInfo === "browser") return strings.t("login.browser")
    if (forti.loginKind === "password") return strings.t("login.password")
    if (forti.loginKind === "passcode") return strings.t("login.passcode")
    if (forti.loginKind === "username") return strings.t("login.username")
    if (forti.loginPrompt !== "") return forti.loginPrompt
    return strings.t("login.waiting")
  }

  function trafficText() {
    return strings.t("status.trafficValue")
      .arg(Model.formatBytes(sentBytes, Commons.I18n.formatNumber))
      .arg(Model.formatBytes(recvBytes, Commons.I18n.formatNumber))
  }

  function openForm() {
    if (!installed) {
      forti.showActionError(forti.lastError || "networkmanager-openconnect is not installed")
      return
    }
    if (changesLocked) {
      forti.showActionError("Disconnect FortiVPN before adding a connection")
      return
    }
    formMode = "add"
    formAuthMode = "password"
    formOpen = true
    deleteArmed = false
    cursorActive = false
    formName = ""
    formGateway = ""
    formUsername = ""
    formRealm = ""
    formDnsSearch = ""
    formDnsPriority = ""
    formOriginalDns = { search: "", priority: "" }
    formTrustedCert = ""
    forti.cancelProbe()
    forti.clearActionError()
    Qt.callLater(function() {
      if (loadedPanel && loadedPanel.nameField)
        loadedPanel.nameField.forceActiveFocus()
    })
  }

  function openEdit(profile) {
    if (!profile) return
    if (changesLocked) {
      forti.showActionError("Disconnect FortiVPN before changing a connection")
      return
    }
    formMode = "edit"
    formAuthMode = (profile.authMode === "saml") ? "saml" : "password"
    formOpen = true
    deleteArmed = false
    cursorActive = false
    formName = String(profile.name || "")
    formGateway = String(profile.gateway || "")
    formUsername = String(profile.username || "")
    formRealm = String(profile.realm || "")
    formDnsSearch = String(profile.dnsSearch || "")
    formDnsPriority = profile.dnsPriority === "0" ? "" : String(profile.dnsPriority || "")
    formOriginalDns = { search: formDnsSearch, priority: formDnsPriority }
    formTrustedCert = String(profile.trustedCert || "")
    forti.cancelProbe()
    forti.clearActionError()
    Qt.callLater(function() {
      if (loadedPanel && loadedPanel.gatewayField)
        loadedPanel.gatewayField.forceActiveFocus()
    })
  }

  function closeForm() {
    formOpen = false
    Qt.callLater(function() { if (loadedPanel) loadedPanel.forceActiveFocus() })
  }

  function dismissForm() {
    if (forti.saving) forti.cancelSave()
    forti.cancelProbe()
    forti.clearActionError()
    closeForm()
  }

  function submitForm() {
    if (forti.saving) return
    var fields = {
      name: formName,
      authMode: formAuthMode,
      gateway: formGateway,
      username: formUsername,
      realm: formRealm,
      trustedCert: formTrustedCert
    }
    if (formDnsSearch !== formOriginalDns.search) fields.dnsSearch = formDnsSearch
    if (formDnsPriority !== formOriginalDns.priority) fields.dnsPriority = formDnsPriority
    if (formMode === "edit") forti.editProfile(fields)
    else forti.addProfile(fields)
  }

  function submitLogin() {
    if (!forti.loginActive) return
    forti.answerLogin(loginAnswer)
    loginAnswer = ""
  }

  function toggleVpn() {
    if (!installed) return
    if (forti.loginActive || forti.connecting) {
      forti.cancelLogin()
      return
    }
    if (busy) return
    if (active) {
      forti.disconnectVpn()
      return
    }
    if (profiles.length === 1 && profiles[0] && profiles[0].safe !== false) {
      if (!opened) open()
      forti.connectProfile(String(profiles[0].name || ""))
      return
    }
    if (!opened) open()
    else if (profiles.length > 0) {
      cursorActive = true
      focusSection = "profiles"
      profileIndex = 0
    } else {
      openForm()
    }
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  onOpenedChanged: if (opened) {
    cursorActive = false
    focusSection = "header"
    profileIndex = 0
    actionFocus = "edit"
    detailsOpen = false
    deleteArmed = false
    installCopied = false
    copyFeedbackTimer.stop()
    if (panelFlick) panelFlick.contentY = 0
    if (!forti.connecting && !forti.loginActive) forti.clearActionError()
    forti.panelOpen = true
    forti.refresh()
    Qt.callLater(function() {
      if (!loadedPanel) return
      if (forti.loginKind !== "") loadedPanel.loginField.forceActiveFocus()
      else loadedPanel.forceActiveFocus()
    })
  } else {
    forti.panelOpen = false
    if (forti.saving) forti.cancelSave()
    if ((forti.loginActive || forti.connecting) && !forti.browserLogin) forti.cancelLogin()
    forti.cancelProbe()
    formOpen = false
    detailsOpen = false
    installCopied = false
    copyFeedbackTimer.stop()
  }

  onProfileIndexChanged: {
    deleteArmed = false
    scrollCursorIntoView()
  }

  Service {
    id: forti
    settings: root.settings
    panelOpen: root.opened
  }

  Timer {
    id: copyFeedbackTimer
    interval: 2000
    repeat: false
    onTriggered: root.installCopied = false
  }

  Connections {
    target: forti
    function onCopied(ok) {
      if (ok) {
        root.installCopied = true
        copyFeedbackTimer.restart()
      } else {
        root.installCopied = false
        copyFeedbackTimer.stop()
        forti.showActionError(strings.t("error.copy"))
      }
    }
    function onInstalledChanged() {
      root.installCopied = false
      copyFeedbackTimer.stop()
      if (!forti.installed && !root.preview) {
        root.formOpen = false
        root.detailsOpen = false
        root.cursorActive = false
      }
    }
    function onProfilesChanged() { root.ensureCursor() }
    function onSaveFinished(ok, kind) {
      if (ok && (kind === "add" || kind === "edit")) {
        forti.cancelProbe()
        root.closeForm()
      } else if (!ok) {
        Qt.callLater(function() {
          if (root.formError) root.scrollItemIntoView(root.formError)
        })
      }
      if (ok && kind === "delete") root.deleteArmed = false
    }
    function onLoginActiveChanged() {
      if (forti.loginActive && !root.opened) root.open()
      if (forti.loginActive) {
        root.formOpen = false
      } else {
        root.loginAnswer = ""
      }
    }
    function onLoginKindChanged() {
      Qt.callLater(function() {
        if (root.opened && forti.loginKind !== "" && root.loadedPanel)
          root.loadedPanel.loginField.forceActiveFocus()
      })
    }
    function onBrowserApprovalNumbersChanged() {
      if (forti.browserApprovalNumbers.length > 0 && !root.opened) root.open()
    }
  }

  Commons.ShellIpc {
    target: root.ipcTarget
    function open(): void { root.open() }
    function close(): void { root.close() }
    function show(): void { root.open() }
    function hide(): void { root.close() }
    function toggle(): void { root.toggle() }
    function refresh(): string { forti.refresh(); return "ok" }
    function connectVpn(): string {
      if (root.active) return "ok"
      if (!root.installed || forti.busy) return "busy"
      if (root.profiles.length === 1 && root.profiles[0] && root.profiles[0].safe !== false) {
        if (!root.opened) root.open()
        forti.connectProfile(String(root.profiles[0].name || ""))
        return "ok"
      }
      root.open()
      return "ok"
    }
    function disconnectVpn(): string { forti.disconnectVpn(); return "ok" }
    function status(): string { return forti.statusText }
    function addForm(): string {
      root.open()
      if (!root.installed) {
        forti.showActionError("networkmanager-openconnect is not installed")
        return "not_installed"
      }
      root.openForm()
      return "ok"
    }
  }

  component InfoPair: Item {
    id: infoPair
    property string label: ""
    property string value: ""
    visible: value !== ""
    width: parent ? parent.width : 0
    implicitHeight: Math.max(infoLabel.implicitHeight, infoValue.implicitHeight)

    Text {
      id: infoLabel
      anchors.left: parent.left
      anchors.top: parent.top
      textFormat: Text.PlainText
      text: infoPair.label
      color: root.foreground
      opacity: 0.6
      font.family: root.fontFamily
      font.pixelSize: root.styleFont.bodySmall
    }

    Text {
      id: infoValue
      anchors.left: infoLabel.right
      anchors.leftMargin: Style.space(8)
      anchors.right: parent.right
      anchors.top: parent.top
      textFormat: Text.PlainText
      text: Model.plainText(infoPair.value, 200)
      color: root.foreground
      font.family: root.fontFamily
      font.pixelSize: root.styleFont.bodySmall
      wrapMode: Text.Wrap
      horizontalAlignment: Text.AlignRight
    }
  }

  component ProfileRow: CursorSurface {
    id: profileRow
    property var profile: null
    property int rowIndex: 0
    readonly property bool currentProfile: (profile && profile.active === true) || (root.active && root.connection !== "" && profile && String(profile.name || "") === root.connection)
    readonly property string metaText: Model.profileMeta(profile)

    hasCursor: root.cursorActive && root.focusSection === "profiles" && root.profileIndex === rowIndex
    current: currentProfile
    foreground: root.foreground
    implicitHeight: Math.max(profileContent.implicitHeight, profileActions.implicitHeight) + root.styleSpacing.rowPaddingX

    MouseArea {
      anchors.left: parent.left
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      anchors.right: profileActions.left
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onEntered: {
        root.cursorActive = true
        root.focusSection = "profiles"
        if (root.profileIndex !== profileRow.rowIndex) root.deleteArmed = false
        root.profileIndex = profileRow.rowIndex
      }
      onClicked: {
        root.deleteArmed = false
        root.profileIndex = profileRow.rowIndex
        root.connectSelected()
      }
    }

    Column {
      id: profileContent
      anchors.left: parent.left
      anchors.right: profileActions.left
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(8)
      spacing: Style.space(1)

      Text {
        width: parent.width
        textFormat: Text.PlainText
        text: Model.plainText(profileRow.profile ? profileRow.profile.name : "", 64)
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: root.styleFont.body
        font.bold: profileRow.currentProfile
        elide: Text.ElideRight
      }

      Text {
        visible: text !== ""
        width: parent.width
        textFormat: Text.PlainText
        text: profileRow.currentProfile ? strings.t("profiles.current").arg(profileRow.metaText) : profileRow.metaText
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: root.styleFont.caption
        elide: Text.ElideRight
      }
    }

    Row {
      id: profileActions
      anchors.right: parent.right
      anchors.rightMargin: Style.space(6)
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(2)

      PanelActionButton {
        iconText: "󰏫"
        tooltipText: Model.plainText(strings.t("action.edit"), 80)
        foreground: root.foreground
        fontFamily: root.fontFamily
        enabled: !root.changesLocked && !root.busy
        hasCursor: root.cursorActive && root.focusSection === "actions" && root.profileIndex === profileRow.rowIndex && root.actionFocus === "edit"
        onHovered: function(on) {
          if (!on) return
          root.cursorActive = true
          root.focusSection = "actions"
          root.actionFocus = "edit"
          if (root.profileIndex !== profileRow.rowIndex) root.deleteArmed = false
          root.profileIndex = profileRow.rowIndex
        }
        onClicked: {
          root.deleteArmed = false
          root.profileIndex = profileRow.rowIndex
          root.openEdit(profileRow.profile)
        }
      }

      PanelActionButton {
        readonly property bool confirming: root.deleteArmed && root.profileIndex === profileRow.rowIndex
        iconText: confirming ? "󰄬" : "󰆴"
        tooltipText: Model.plainText(confirming ? strings.t("action.confirmDelete") : strings.t("action.delete"), 80)
        foreground: root.foreground
        hoverColor: confirming ? root.urgent : root.foreground
        fontFamily: root.fontFamily
        enabled: !root.changesLocked && !root.busy
        hasCursor: root.cursorActive && root.focusSection === "actions" && root.profileIndex === profileRow.rowIndex && root.actionFocus === "delete"
        onHovered: function(on) {
          if (!on) return
          root.cursorActive = true
          root.focusSection = "actions"
          root.actionFocus = "delete"
          if (root.profileIndex !== profileRow.rowIndex) root.deleteArmed = false
          root.profileIndex = profileRow.rowIndex
        }
        onClicked: {
          if (root.profileIndex !== profileRow.rowIndex) root.deleteArmed = false
          root.profileIndex = profileRow.rowIndex
          root.requestDelete()
        }
      }
    }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    tooltipText: root.tooltipText
    iconComponent: Component {
      Item {
        Text {
          anchors.centerIn: parent
          textFormat: Text.PlainText
          text: root.active ? "󰦝" : "󰳌"
          color: root.barIconColor
          font.family: root.fontFamily
          font.pixelSize: button.iconSize
        }
      }
    }
    onPressed: function(buttonCode) {
      if (buttonCode === Qt.RightButton) root.toggleVpn()
      else if (buttonCode === Qt.MiddleButton) forti.refresh()
      else root.toggle()
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: root.loadedPanel
    contentWidth: panel.fittedContentWidth(Style.space(420))
    contentHeight: panel.fittedContentHeight(panel.loadedContentHeight)

    content: PanelKeyCatcher {
      id: keyCatcher
      property alias panelFlick: panelFlick
      property alias profileColumn: profileColumn
      property alias addButton: addButton
      property alias formError: formError
      property alias nameField: nameField
      property alias gatewayField: gatewayField
      property alias usernameField: usernameField
      property alias realmField: realmField
      property alias trustedCertField: trustedCertField
      property alias loginField: loginField
      implicitHeight: column.implicitHeight
      anchors.fill: parent
      blocked: root.formOpen || root.loginActive
      Keys.onEscapePressed: function(event) {
        if (forti.browserLogin) forti.cancelLogin()
        else event.accepted = false
      }
      onMoveRequested: function(dx, dy) {
        if (root.formOpen || root.loginActive) return
        if (!root.cursorActive) { root.cursorActive = true; return }
        root.moveCursor(dx, dy)
      }
      onActivateRequested: {
        if (root.cursorActive || root.formOpen) root.activateCursor()
      }
      onCloseRequested: {
        if (root.loginActive || forti.connecting) forti.cancelLogin()
        else if (root.formOpen) root.dismissForm()
        else root.close()
      }
      onTabRequested: function(direction) {
        if (!root.formOpen && !root.loginActive) root.switchPanel(direction)
      }

      Flickable {
        id: panelFlick
        anchors.fill: parent
        contentWidth: width
        contentHeight: column.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        flickableDirection: Flickable.VerticalFlick
        interactive: contentHeight > height
        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

        Column {
          id: column
          width: panelFlick.width
          spacing: Style.space(12)

          Item {
            id: header
            width: parent.width
            implicitHeight: hero.implicitHeight
            readonly property bool ringVisible: root.headerHasCursor
            readonly property bool detailsRing: root.detailsHasCursor
            function focusHero() { root.setHeaderCursor() }
            function focusDetails() {
              root.cursorActive = true
              root.focusSection = "details"
            }

            PanelHero {
              id: hero
              width: parent.width
              title: Model.plainText(strings.t("title"), 64)
              meta: root.heroMeta
              foreground: root.foreground
              fontFamily: root.fontFamily
              iconOpacity: root.active ? 1.0 : 0.5
              iconComponent: Component {
                Text {
                  textFormat: Text.PlainText
                  text: root.active ? "󰦝" : "󰳌"
                  color: root.iconColor
                  font.family: root.fontFamily
                  font.pixelSize: root.styleFont.display
                }
              }
              trailingControl: Component {
                Row {
                  spacing: Style.space(8)

                  Button {
                    visible: root.active && !root.loginActive
                    anchors.verticalCenter: parent.verticalCenter
                    iconText: root.detailsOpen ? "󰅃" : "󰅀"
                    tooltipText: Model.plainText(root.detailsOpen ? strings.t("status.hideDetails") : strings.t("status.details"), 80)
                    foreground: root.foreground
                    fontFamily: root.fontFamily
                    hasCursor: header.detailsRing
                    onHovered: function(on) { if (on) header.focusDetails() }
                    onClicked: root.detailsOpen = !root.detailsOpen
                  }

                  ToggleSwitch {
                    id: powerSwitch
                    visible: root.installed
                    anchors.verticalCenter: parent.verticalCenter
                    checked: root.active
                    busy: root.busy
                    hasCursor: header.ringVisible
                    foreground: hero.foreground
                    onHovered: function(on) { if (on) header.focusHero() }
                    onToggled: root.toggleVpn()

                    PanelToolTip {
                      visible: powerSwitch.containsMouse
                      text: root.toggleHint
                      fontFamily: hero.fontFamily
                    }
                  }
                }
              }
            }
          }

          BorderSurface {
            id: formError
            visible: root.translatedError !== "" && !(root.missingBackendVisible && root.isMissingDependencyError)
            width: parent.width
            radius: Style.cornerRadius
            color: Style.normalFillFor(root.urgent)
            borderSpec: Border.flat(root.urgent, Style.normalBorderWidth)
            implicitHeight: noticeText.implicitHeight + Style.space(16)

            Text {
              id: noticeText
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.leftMargin: Style.space(10)
              anchors.rightMargin: Style.space(10)
              textFormat: Text.PlainText
              text: root.translatedError
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: root.styleFont.bodySmall
              wrapMode: Text.WordWrap
            }
          }

          Column {
            visible: root.active && !root.loginActive
            width: parent.width
            spacing: root.styleSpacing.labelGap
            InfoPair { label: strings.t("status.address"); value: root.virtualIp !== "" ? root.virtualIp : root.gateway }
            InfoPair { visible: root.dnsSuffix !== ""; label: strings.t("status.dnsSuffix"); value: root.dnsSuffix }
            InfoPair { visible: root.connectedSeconds > 0; label: strings.t("status.duration"); value: Model.formatDuration(root.connectedSeconds, Commons.I18n.formatNumber) }
            InfoPair {
              visible: root.sentBytes > 0 || root.recvBytes > 0
              label: strings.t("status.traffic")
              value: root.trafficText()
            }

            Column {
              visible: root.detailsOpen
              width: parent.width
              spacing: root.styleSpacing.labelGap
              InfoPair { visible: root.gateway !== ""; label: strings.t("status.gateway"); value: root.gateway }
              InfoPair { visible: root.device !== ""; label: strings.t("status.device"); value: root.device }
              InfoPair { visible: root.virtualIp6 !== ""; label: strings.t("status.address6"); value: root.virtualIp6 }
              InfoPair { visible: root.dns !== ""; label: strings.t("status.dns"); value: root.dns }
              InfoPair { visible: root.routes !== ""; label: strings.t("status.routes"); value: root.routes }
            }
          }

          PanelSeparator {
            visible: !root.loginActive && (root.installed || (!root.preview && forti.statusReady && forti.statusOk))
            foreground: root.foreground
          }

          Column {
            visible: root.missingBackendVisible
            width: parent.width
            spacing: Style.space(8)

            Text {
              width: parent.width
              textFormat: Text.PlainText
              text: strings.t("missing.title")
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: root.styleFont.body
              horizontalAlignment: Text.AlignHCenter
              wrapMode: Text.WordWrap
            }

            Text {
              width: parent.width
              textFormat: Text.PlainText
              text: strings.t("missing.body")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: root.styleFont.caption
              horizontalAlignment: Text.AlignHCenter
              wrapMode: Text.WordWrap
            }

            BorderSurface {
              visible: root.missingInstallCommand !== ""
              width: parent.width
              radius: Style.cornerRadius
              color: Style.normalFillFor(root.foreground)
              borderSpec: Border.flat(root.foreground, Style.normalBorderWidth)
              implicitHeight: Math.max(missingCmdText.implicitHeight, copyCommandButton.implicitHeight) + Style.space(12)

              Text {
                id: missingCmdText
                anchors.left: parent.left
                anchors.right: copyCommandButton.left
                anchors.verticalCenter: parent.verticalCenter
                anchors.leftMargin: Style.space(10)
                anchors.rightMargin: Style.space(6)
                textFormat: Text.PlainText
                text: root.missingInstallCommand
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: root.styleFont.caption
                wrapMode: Text.WrapAnywhere
              }

              PanelActionButton {
                id: copyCommandButton
                anchors.right: parent.right
                anchors.rightMargin: Style.space(6)
                anchors.verticalCenter: parent.verticalCenter
                iconText: root.installCopied ? "󰄬" : "󰆏"
                tooltipText: Model.plainText(root.installCopied ? strings.t("action.copied") : strings.t("action.copy"), 80)
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: forti.copyText(root.missingInstallCommand)
              }
            }

            Button {
              anchors.horizontalCenter: parent.horizontalCenter
              text: strings.t("hint.refresh")
              foreground: root.foreground
              fontFamily: root.fontFamily
              enabled: !forti.refreshing
              onClicked: forti.refresh()
            }
          }

          Column {
            visible: root.installed && !root.loginActive && !root.formOpen
            width: parent.width
            spacing: Style.space(10)

            Item {
              width: parent.width
              height: Math.max(profilesHeader.implicitHeight, addButton.implicitHeight)

              PanelSectionHeader {
                id: profilesHeader
                anchors.left: parent.left
                anchors.verticalCenter: parent.verticalCenter
                text: strings.t("section.profiles")
                foreground: root.foreground
                fontFamily: root.fontFamily
              }

              Button {
                id: lockedInfo
                visible: root.changesLocked
                anchors.left: profilesHeader.right
                anchors.leftMargin: Style.space(4)
                anchors.verticalCenter: parent.verticalCenter
                iconText: "󰋽"
                tooltipText: Model.plainText(strings.t("profiles.locked"), 160)
                foreground: root.dim
                fontFamily: root.fontFamily
              }

              Button {
                id: addButton
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                iconText: "󰐕"
                tooltipText: Model.plainText(strings.t("action.add"), 80)
                foreground: root.foreground
                fontFamily: root.fontFamily
                enabled: !root.changesLocked
                opacity: root.changesLocked ? 0.45 : 1
                hasCursor: root.cursorActive && root.focusSection === "add"
                onHovered: function(on) {
                  if (!on) return
                  root.cursorActive = true
                  root.focusSection = "add"
                }
                onClicked: root.openForm()
              }
            }

            Text {
              visible: root.profiles.length === 0
              width: parent.width
              textFormat: Text.PlainText
              text: strings.t("profiles.empty")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: root.styleFont.body
              horizontalAlignment: Text.AlignHCenter
            }

            Text {
              visible: root.profiles.length === 0
              width: parent.width
              textFormat: Text.PlainText
              text: strings.t("profiles.emptyHint")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: root.styleFont.caption
              horizontalAlignment: Text.AlignHCenter
              wrapMode: Text.WordWrap
            }

            Column {
              id: profileColumn
              visible: root.profiles.length > 0
              width: parent.width
              spacing: Style.space(6)

              Repeater {
                model: root.profiles
                ProfileRow {
                  required property var modelData
                  required property int index
                  width: profileColumn.width
                  profile: modelData
                  rowIndex: index
                }
              }
            }
          }

          Column {
            visible: root.loginActive
            width: parent.width
            spacing: Style.space(8)

            PanelSectionHeader {
              text: strings.t("login.title")
              foreground: root.foreground
              fontFamily: root.fontFamily
            }

            Text {
              width: parent.width
              textFormat: Text.PlainText
              text: root.loginMessage()
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: root.styleFont.bodySmall
              wrapMode: Text.WordWrap
            }

            TextField {
              id: loginField
              visible: forti.loginKind !== ""
              width: parent.width
              text: root.loginAnswer
              password: forti.loginSecret
              placeholderText: strings.t("login.answer")
              foreground: root.foreground
              font.family: root.fontFamily
              onTextChanged: root.loginAnswer = text
              Keys.onReturnPressed: root.submitLogin()
              Keys.onEscapePressed: forti.cancelLogin()
            }

            Flow {
              visible: forti.browserApprovalNumbers.length > 0
              width: parent.width
              spacing: Style.space(8)

              Repeater {
                model: forti.browserApprovalNumbers
                Button {
                  required property string modelData
                  text: Model.plainText(modelData, 4)
                  bordered: true
                  focusable: true
                  foreground: root.foreground
                  fontFamily: root.fontFamily
                  onClicked: forti.approveBrowser(modelData)
                }
              }
            }

            Row {
              width: parent.width
              spacing: Style.space(8)

              Button {
                visible: forti.loginKind !== ""
                text: strings.t("login.continue")
                selected: true
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: root.submitLogin()
              }

              Button {
                text: strings.t("form.cancel")
                focusable: true
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: forti.cancelLogin()
              }
            }
          }

          Column {
            visible: root.formOpen
            width: parent.width
            spacing: Style.space(8)

            PanelSectionHeader {
              text: root.formMode === "edit" ? strings.t("form.editTitle") : strings.t("form.title")
              foreground: root.foreground
              fontFamily: root.fontFamily
            }

            Row {
              width: parent.width
              spacing: Style.space(6)

              Button {
                text: strings.t("form.authPassword")
                selected: root.formAuthMode === "password"
                foreground: root.foreground
                fontFamily: root.fontFamily
                enabled: !forti.saving
                onClicked: root.formAuthMode = "password"
              }

              Button {
                text: strings.t("form.authSaml")
                selected: root.formAuthMode === "saml"
                foreground: root.foreground
                fontFamily: root.fontFamily
                enabled: !forti.saving
                onClicked: root.formAuthMode = "saml"
              }
            }

            TextField {
              id: nameField
              width: parent.width
              enabled: !forti.saving && root.formMode === "add"
              text: root.formName
              placeholderText: strings.t("form.name")
              foreground: root.foreground
              font.family: root.fontFamily
              onTextChanged: root.formName = text
              Keys.onReturnPressed: gatewayField.forceActiveFocus()
              Keys.onEscapePressed: root.dismissForm()
            }

            TextField {
              id: gatewayField
              width: parent.width
              enabled: !forti.saving
              text: root.formGateway
              placeholderText: strings.t("form.gateway")
              foreground: root.foreground
              font.family: root.fontFamily
              onTextChanged: {
                root.formGateway = text
                forti.clearProbe()
              }
              Keys.onReturnPressed: {
                if (root.formAuthMode === "password") usernameField.forceActiveFocus()
                else realmField.forceActiveFocus()
              }
              Keys.onEscapePressed: root.dismissForm()
            }

            TextField {
              id: usernameField
              visible: root.formAuthMode === "password"
              width: parent.width
              enabled: !forti.saving
              text: root.formUsername
              placeholderText: strings.t("form.username")
              foreground: root.foreground
              font.family: root.fontFamily
              onTextChanged: root.formUsername = text
              Keys.onReturnPressed: realmField.forceActiveFocus()
              Keys.onEscapePressed: root.dismissForm()
            }

            TextField {
              id: realmField
              width: parent.width
              enabled: !forti.saving
              text: root.formRealm
              placeholderText: strings.t("form.realm")
              foreground: root.foreground
              font.family: root.fontFamily
              onTextChanged: root.formRealm = text
              Keys.onReturnPressed: dnsSearchField.forceActiveFocus()
              Keys.onEscapePressed: root.dismissForm()
            }

            TextField {
              id: dnsSearchField
              width: parent.width
              enabled: !forti.saving
              text: root.formDnsSearch
              placeholderText: strings.t("form.dnsSearch")
              Accessible.name: strings.t("form.dnsSearch")
              foreground: root.foreground
              font.family: root.fontFamily
              onTextChanged: root.formDnsSearch = text
              Keys.onReturnPressed: dnsPriorityField.forceActiveFocus()
              Keys.onEscapePressed: root.dismissForm()
            }

            TextField {
              id: dnsPriorityField
              width: parent.width
              enabled: !forti.saving
              text: root.formDnsPriority
              placeholderText: strings.t("form.dnsPriority")
              Accessible.name: strings.t("form.dnsPriority")
              foreground: root.foreground
              font.family: root.fontFamily
              onTextChanged: root.formDnsPriority = text
              Keys.onReturnPressed: trustedCertField.forceActiveFocus()
              Keys.onEscapePressed: root.dismissForm()
            }

            TextField {
              id: trustedCertField
              width: parent.width
              enabled: !forti.saving
              text: root.formTrustedCert
              placeholderText: strings.t("form.trustedCert")
              foreground: root.foreground
              font.family: root.fontFamily
              onTextChanged: root.formTrustedCert = text
              Keys.onReturnPressed: root.submitForm()
              Keys.onEscapePressed: root.dismissForm()
            }

            Button {
              width: parent.width
              bordered: true
              iconText: "󱆈"
              text: forti.probing ? strings.t("form.probing") : strings.t("form.probe")
              enabled: !forti.probing && !forti.saving && root.formGateway.trim() !== ""
              foreground: root.foreground
              fontFamily: root.fontFamily
              onClicked: forti.probeCert(root.formGateway)
            }

            BorderSurface {
              visible: forti.probedSha256 !== ""
              width: parent.width
              radius: Style.cornerRadius
              color: Style.normalFillFor(root.foreground)
              borderSpec: Border.flat(root.foreground, Style.normalBorderWidth)
              implicitHeight: probeCol.implicitHeight + Style.space(18)

              Column {
                id: probeCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.leftMargin: Style.space(10)
                anchors.rightMargin: Style.space(10)
                spacing: Style.space(6)

                Row {
                  width: parent.width
                  spacing: Style.space(6)

                  Text {
                    anchors.verticalCenter: parent.verticalCenter
                    textFormat: Text.PlainText
                    text: "󱆈"
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: root.styleFont.body
                  }

                  Text {
                    anchors.verticalCenter: parent.verticalCenter
                    width: parent.width - Style.space(24)
                    textFormat: Text.PlainText
                    text: strings.t("probe.title")
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: root.styleFont.bodySmall
                    font.bold: true
                    elide: Text.ElideRight
                  }
                }

                InfoPair { label: strings.t("probe.sha256"); value: Model.shortFingerprint(forti.probedSha256) }
                InfoPair { visible: forti.probedSubject !== ""; label: strings.t("probe.subject"); value: forti.probedSubject }
                InfoPair { visible: forti.probedIssuer !== ""; label: strings.t("probe.issuer"); value: forti.probedIssuer }
                InfoPair { visible: forti.probedNotAfter !== ""; label: strings.t("probe.expires"); value: forti.probedNotAfter }

                Button {
                  width: parent.width
                  iconText: "󰄬"
                  text: root.probedCertMatchesInput ? strings.t("form.certPinned") : strings.t("form.useCert")
                  selected: !root.probedCertMatchesInput
                  enabled: !forti.saving
                  foreground: root.foreground
                  fontFamily: root.fontFamily
                  onClicked: root.formTrustedCert = forti.probedSha256
                }
              }
            }

            Row {
              width: parent.width
              spacing: Style.space(8)

              Button {
                text: forti.saving ? strings.t("form.saving") : strings.t("form.save")
                selected: true
                enabled: !forti.saving
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: root.submitForm()
              }

              Button {
                text: strings.t("form.cancel")
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: root.dismissForm()
              }
            }
          }
        }
      }
    }
  }
}

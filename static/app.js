const deviceSelect = document.querySelector('#device');
const connectButton = document.querySelector('#connect-button');
const statusBox = document.querySelector('#connection-status');
const results = document.querySelector('#results');
const portsElement = document.querySelector('#ports');
const summary = document.querySelector('#summary');
const dialog = document.querySelector('#action-dialog');
const actionTitle = document.querySelector('#action-title');
const actionDescription = document.querySelector('#action-description');
const deploymentLabel = document.querySelector('#deployment-label');
const AUTO_REFRESH_MS = 60_000;
let currentDevice = null;
let pendingAction = null;
let refreshInProgress = false;
let maintenanceInProgress = false;

function setStatus(text, type = 'idle') { statusBox.textContent = text; statusBox.className = `status ${type}`; }
function apiError(data) { return typeof data.detail === 'string' ? data.detail : 'Request failed.'; }

async function loadDevices() {
  try {
    const response = await fetch('/api/devices');
    const data = await response.json();
    if (!response.ok) throw new Error(apiError(data));
    deviceSelect.replaceChildren(new Option('Select a managed switch', ''));
    data.devices.forEach(device => deviceSelect.add(new Option(device.name, device.name)));
  } catch (error) {
    deviceSelect.replaceChildren(new Option('Unable to load managed devices', ''));
    setStatus(error.message, 'error');
  }
}

async function loadUiConfig() {
  try {
    const response = await fetch('/api/ui');
    const data = await response.json();
    if (!response.ok) throw new Error(apiError(data));
    if (typeof data.deployment_label === 'string' && data.deployment_label) {
      deploymentLabel.textContent = data.deployment_label;
      deploymentLabel.classList.remove('hidden');
    }
  } catch (_) {
    // The dashboard remains usable if optional presentation configuration is unavailable.
  }
}

function actionButton(label, action, port) {
  const button = document.createElement('button');
  button.type = 'button'; button.className = 'secondary maintenance'; button.textContent = label;
  button.addEventListener('click', () => requestAction(port.interface, action));
  return button;
}

function render(data) {
  currentDevice = data.device;
  const count = data.counts;
  summary.textContent = `${data.device} (${data.host}) — refreshed ${new Date(data.refreshed_at).toLocaleString()} — ${data.ports.length} interfaces: ${count.active} active, ${count.disconnected} disconnected, ${count.disabled} disabled, ${count.error} error-disabled, ${count.unknown} other.`;
  portsElement.replaceChildren(...data.ports.map(port => {
    const card = document.createElement('article'); card.className = `port ${port.category}`;
    const label = port.description || port.name;
    const fields = [[port.status, 'state'], [label, 'description'], [port.vlan && `VLAN: ${port.vlan}`], [port.duplex && port.speed ? `${port.duplex} / ${port.speed}` : port.speed], [port.media_type, 'media']];
    card.innerHTML = '<h3></h3>'; card.querySelector('h3').textContent = port.interface;
    fields.filter(([value]) => value).forEach(([value, cls = 'details']) => { const item = document.createElement('div'); item.className = cls; item.textContent = value; card.append(item); });
    if (port.poe && port.poe.watts > 0) { const power = document.createElement('div'); power.className = 'poe'; power.textContent = `PoE draw: ${port.poe.watts.toFixed(1)} W (${port.poe.admin}/${port.poe.oper})`; card.append(power); }
    const actions = document.createElement('div'); actions.className = 'actions port-actions';
    actions.append(actionButton('Bounce port', 'bounce_port', port));
    if (port.poe || port.status === 'connected') actions.append(actionButton('Bounce PoE', 'bounce_poe', port));
    card.append(actions);
    const macDetails = document.createElement('details'); macDetails.className = 'mac-details';
    const macs = port.mac_addresses || []; const macSummary = document.createElement('summary'); macSummary.textContent = `MAC addresses (${macs.length})`; macDetails.append(macSummary);
    const macBody = document.createElement(macs.length ? 'ul' : 'div'); macBody.className = macs.length ? 'mac-list' : 'details';
    if (macs.length) macs.forEach(entry => { const item = document.createElement('li'); item.textContent = `${entry.mac} — VLAN ${entry.vlan} (${entry.entry_type})`; macBody.append(item); }); else macBody.textContent = 'No MAC addresses currently learned.';
    macDetails.append(macBody); card.append(macDetails);
    const linkDetails = document.createElement('details'); const events = port.link_events || []; linkDetails.className = `link-details${events.length ? ' has-events' : ''}`;
    const linkSummary = document.createElement('summary'); linkSummary.textContent = `Link events in switch log (${events.length})`; linkDetails.append(linkSummary);
    const linkBody = document.createElement(events.length ? 'ul' : 'div'); linkBody.className = events.length ? 'link-list' : 'details';
    if (events.length) events.forEach(event => { const item = document.createElement('li'); item.textContent = `${event.timestamp} — ${event.source}: ${event.state}`; linkBody.append(item); }); else linkBody.textContent = 'No matching LINK or LINEPROTO transitions in the current switch log buffer.';
    linkDetails.append(linkBody); card.append(linkDetails);
    return card;
  }));
  results.classList.remove('hidden'); setStatus(`Connected to ${data.device}`, 'ok');
}

async function refresh(automatic = false) {
  const device = deviceSelect.value;
  if (!device) {
    if (!automatic) setStatus('Select a managed switch first.', 'error');
    return;
  }
  if (refreshInProgress || maintenanceInProgress) return;
  refreshInProgress = true;
  connectButton.disabled = true;
  setStatus(automatic ? 'Auto-refreshing switch status…' : 'Collecting switch status…', 'loading');
  try {
    const response = await fetch(`/api/connect/${encodeURIComponent(device)}`, {method: 'POST'});
    const data = await response.json();
    if (!response.ok) throw new Error(apiError(data));
    render(data);
  } catch (error) {
    setStatus(error.message, 'error');
  } finally {
    refreshInProgress = false;
    connectButton.disabled = false;
  }
}

function requestAction(interfaceName, action) {
  if (!currentDevice) return;
  pendingAction = {device: currentDevice, interface: interfaceName, action};
  const name = action === 'bounce_port' ? 'port bounce' : 'PoE bounce';
  actionTitle.textContent = `Confirm ${name}`;
  actionDescription.textContent = `${currentDevice} — ${interfaceName}. The action sends the fixed IOS commands, waits 30 seconds, then restores service.`;
  dialog.showModal();
}

dialog.addEventListener('close', async () => {
  if (dialog.returnValue !== 'confirm' || !pendingAction) { pendingAction = null; return; }
  const payload = {...pendingAction, confirmed: true};
  pendingAction = null;
  maintenanceInProgress = true;
  setStatus('Maintenance action in progress (30 seconds)…', 'loading');
  try {
    const response = await fetch('/api/actions', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)});
    const data = await response.json();
    if (!response.ok) throw new Error(apiError(data));
    setStatus(data.message, 'ok');
  } catch (error) {
    setStatus(error.message, 'error');
  } finally {
    maintenanceInProgress = false;
  }
  await refresh();
});

connectButton.addEventListener('click', () => refresh());
deviceSelect.addEventListener('change', () => {
  currentDevice = null;
  results.classList.add('hidden');
  setStatus(deviceSelect.value ? 'Ready to connect' : 'Not connected', 'idle');
});
setInterval(() => refresh(true), AUTO_REFRESH_MS);
loadDevices();
loadUiConfig();

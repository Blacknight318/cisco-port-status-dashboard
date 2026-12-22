const deviceSelect = document.querySelector('#device');
const connectButton = document.querySelector('#connect-button');
const statusBox = document.querySelector('#connection-status');
const freshnessBox = document.querySelector('#snapshot-freshness');
const actionOutcome = document.querySelector('#action-outcome');
const results = document.querySelector('#results');
const portsElement = document.querySelector('#ports');
const summary = document.querySelector('#summary');
const dialog = document.querySelector('#action-dialog');
const actionTitle = document.querySelector('#action-title');
const actionDescription = document.querySelector('#action-description');
const actionConfirm = document.querySelector('#action-confirm');
const deploymentLabel = document.querySelector('#deployment-label');
const operationPanel = document.querySelector('#operation-panel');
const operationsElement = document.querySelector('#operations');
const AUTO_REFRESH_MS = 60_000;
let currentDevice = null, pendingAction = null, refreshInProgress = false, maintenanceInProgress = false;
let selectionVersion = 0, refreshVersion = 0, activeController = null, canMaintain = false, lastSnapshot = null;
const expandedEvidence = new Set();

function setStatus(text, type = 'idle') { statusBox.textContent = text; statusBox.className = `status ${type}`; }
function setFreshness(text, type = 'idle') { freshnessBox.textContent = text; freshnessBox.className = `status ${type}`; }
function setOutcome(text, type = 'idle') { actionOutcome.textContent = text; actionOutcome.className = `status ${type}`; actionOutcome.classList.remove('hidden'); }
function apiError(data) { return typeof data.detail === 'string' ? data.detail : 'Request failed.'; }
function updateControls() { const busy = refreshInProgress || maintenanceInProgress || pendingAction; connectButton.disabled = !deviceSelect.value || busy; deviceSelect.disabled = maintenanceInProgress; document.querySelectorAll('.maintenance').forEach(button => { button.disabled = !canMaintain || busy; }); actionConfirm.disabled = maintenanceInProgress; }
function currentSnapshotFor(device) { return lastSnapshot && lastSnapshot.device === device ? lastSnapshot : null; }
async function loadOperations() {
  if (!canMaintain) { operationPanel.classList.add('hidden'); return; }
  try { const response = await fetch('/api/operations', {headers: {'X-Requested-With': 'CiscoPortStatusDashboard'}}); const data = await response.json(); if (!response.ok) throw new Error(apiError(data)); operationsElement.replaceChildren(...data.operations.map(operation => { const item = document.createElement('p'); item.className = operation.phase === 'recovery_required' ? 'status error' : 'status idle'; item.textContent = `${operation.updated_at} — ${operation.device} ${operation.interface}: ${operation.action} (${operation.phase})${operation.detail ? ` — ${operation.detail}` : ''}`; return item; })); if (!data.operations.length) operationsElement.textContent = 'No recorded maintenance actions.'; operationPanel.classList.remove('hidden'); }
  catch (_) { operationPanel.classList.add('hidden'); }
}

async function loadDevices() {
  try { const response = await fetch('/api/devices'); const data = await response.json(); if (!response.ok) throw new Error(apiError(data)); deviceSelect.replaceChildren(new Option('Select a managed switch', '')); data.devices.forEach(device => deviceSelect.add(new Option(device.name, device.name))); }
  catch (error) { deviceSelect.replaceChildren(new Option('Unable to load managed devices', '')); setStatus(error.message, 'error'); }
  finally { updateControls(); }
}
async function loadUiConfig() {
  try { const response = await fetch('/api/ui'); const data = await response.json(); if (!response.ok) throw new Error(apiError(data)); canMaintain = data.can_maintain === true; if (typeof data.deployment_label === 'string' && data.deployment_label) { deploymentLabel.textContent = data.deployment_label; deploymentLabel.classList.remove('hidden'); } }
  catch (_) { canMaintain = false; }
  finally { updateControls(); await loadOperations(); }
}
function actionButton(label, action, port) { const button = document.createElement('button'); button.type = 'button'; button.className = 'secondary maintenance'; button.textContent = label; button.disabled = !canMaintain; button.addEventListener('click', () => requestAction(port.interface, action)); return button; }
function evidenceSection(title, entries, formatEntry, valid, key) { const section = document.createElement('details'); section.className = 'evidence'; section.open = expandedEvidence.has(key); section.addEventListener('toggle', () => { if (section.open) expandedEvidence.add(key); else expandedEvidence.delete(key); }); const heading = document.createElement('summary'); heading.textContent = valid ? `${title} (${entries.length})` : `${title} (unavailable)`; section.append(heading); const list = document.createElement('ul'); if (!valid) { const item = document.createElement('li'); item.textContent = 'The switch did not return a valid response for this collection.'; list.append(item); } else if (!entries.length) { const item = document.createElement('li'); item.textContent = 'None observed.'; list.append(item); } else entries.forEach(entry => { const item = document.createElement('li'); item.textContent = formatEntry(entry); list.append(item); }); section.append(list); return section; }
function render(data) {
  currentDevice = data.device; lastSnapshot = {device: data.device, refreshedAt: data.refreshed_at}; const count = data.counts;
  summary.textContent = `${data.device} (${data.host}) — collected ${new Date(data.refreshed_at).toLocaleString()} — ${data.ports.length} interfaces: ${count.active} active, ${count.disconnected} disconnected, ${count.disabled} disabled, ${count.error} error-disabled, ${count.unknown} other.`;
  portsElement.replaceChildren(...data.ports.map(port => { const card = document.createElement('article'); card.className = `port ${port.category}`; const label = port.description || port.name; const fields = [[port.status, 'state'], [label, 'description'], [port.vlan && `VLAN: ${port.vlan}`], [port.duplex && port.speed ? `${port.duplex} / ${port.speed}` : port.speed], [port.media_type, 'media'], [port.vlan?.toLowerCase() === 'trunk' && port.native_vlan && `Native VLAN: ${port.native_vlan}`]]; card.innerHTML = '<h3></h3>'; card.querySelector('h3').textContent = port.interface; fields.filter(([value]) => value).forEach(([value, cls = 'details']) => { const item = document.createElement('div'); item.className = cls; item.textContent = value; card.append(item); }); if (port.poe && port.poe.watts > 0) { const power = document.createElement('div'); power.className = 'poe'; power.textContent = `PoE draw: ${port.poe.watts.toFixed(1)} W (${port.poe.admin}/${port.poe.oper})`; card.append(power); } card.append(evidenceSection('MAC addresses', port.mac_addresses || [], entry => `VLAN ${entry.vlan} · ${entry.mac} · ${entry.entry_type}`, data.sections?.mac_addresses !== false, `${data.device}:${port.interface}:mac_addresses`)); card.append(evidenceSection('Link events', port.link_events || [], entry => `${entry.timestamp} · ${entry.source} ${entry.state}`, data.sections?.link_events !== false, `${data.device}:${port.interface}:link_events`)); if (canMaintain) { const actions = document.createElement('div'); actions.className = 'actions port-actions'; actions.append(actionButton('Bounce port', 'bounce_port', port)); if (port.poe || port.status === 'connected') actions.append(actionButton('Bounce PoE', 'bounce_poe', port)); card.append(actions); } return card; }));
  results.classList.remove('hidden'); setStatus(`Connected to ${data.device}`, 'ok'); setFreshness(`Snapshot collected ${new Date(data.refreshed_at).toLocaleString()}.`, 'ok'); updateControls();
}
async function refresh(automatic = false) {
  const device = deviceSelect.value; if (!device) { if (!automatic) setStatus('Select a managed switch first.', 'error'); return; } if (maintenanceInProgress) return;
  const version = ++refreshVersion, selection = selectionVersion; if (activeController) activeController.abort(); const controller = new AbortController(); activeController = controller; refreshInProgress = true; updateControls(); setStatus(automatic ? 'Refreshing switch status…' : 'Collecting switch status…', 'loading');
  try { const response = await fetch(`/api/connect/${encodeURIComponent(device)}`, {method: 'POST', signal: controller.signal}); const data = await response.json(); if (!response.ok) throw new Error(apiError(data)); if (version !== refreshVersion || selection !== selectionVersion || deviceSelect.value !== device || data.device !== device) return; render(data); }
  catch (error) { if (error.name === 'AbortError' || version !== refreshVersion || selection !== selectionVersion) return; const snapshot = currentSnapshotFor(device); if (snapshot) { setStatus('Latest refresh failed; displayed cards are stale.', 'error'); setFreshness(`Stale snapshot from ${new Date(snapshot.refreshedAt).toLocaleString()}: ${error.message}`, 'error'); } else setStatus(error.message, 'error'); }
  finally { if (version === refreshVersion) { refreshInProgress = false; activeController = null; updateControls(); } }
}
function requestAction(interfaceName, action) { if (!canMaintain || !currentDevice || refreshInProgress || maintenanceInProgress) return; pendingAction = {device: currentDevice, interface: interfaceName, action, selectionVersion}; const name = action === 'bounce_port' ? 'port bounce' : 'PoE bounce'; actionTitle.textContent = `Confirm ${name}`; actionDescription.textContent = `${currentDevice} — ${interfaceName}. The action sends fixed IOS commands, waits 30 seconds, then restores service.`; updateControls(); dialog.showModal(); }
dialog.addEventListener('close', async () => { const payload = pendingAction; pendingAction = null; updateControls(); if (dialog.returnValue !== 'confirm' || !payload) return; if (payload.selectionVersion !== selectionVersion || payload.device !== deviceSelect.value) { setOutcome('Maintenance action cancelled because the selected device changed.', 'error'); return; } maintenanceInProgress = true; updateControls(); setStatus('Maintenance action in progress (30 seconds)…', 'loading'); try { const response = await fetch('/api/actions', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Requested-With': 'CiscoPortStatusDashboard'}, body: JSON.stringify({...payload, confirmed: true})}); const data = await response.json(); if (!response.ok) throw new Error(apiError(data)); setOutcome(`${data.message} Operation ${data.operation_id}.`, 'ok'); } catch (error) { setOutcome(`Maintenance action failed: ${error.message}`, 'error'); } finally { maintenanceInProgress = false; updateControls(); await loadOperations(); } await refresh(); });
connectButton.addEventListener('click', () => refresh());
deviceSelect.addEventListener('change', () => { selectionVersion++; refreshVersion++; if (activeController) activeController.abort(); activeController = null; refreshInProgress = false; currentDevice = null; pendingAction = null; if (dialog.open) dialog.close(); lastSnapshot = null; results.classList.add('hidden'); setFreshness(deviceSelect.value ? 'No current snapshot for selected device.' : '', 'idle'); setStatus(deviceSelect.value ? 'Ready to connect' : 'Not connected', 'idle'); updateControls(); if (deviceSelect.value) refresh(); });
setInterval(() => refresh(true), AUTO_REFRESH_MS); loadDevices(); loadUiConfig();
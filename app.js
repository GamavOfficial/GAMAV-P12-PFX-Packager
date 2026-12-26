/* GAMAV P12/PFX Packager
 * Uses node-forge in the browser. No network requests are made by this application code.
 * Supported key input in this build: RSA PEM (PKCS#1 / PKCS#8; encrypted RSA PEM where forge can decrypt it).
 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = { keyFile: null, certFile: null, chainFiles: [], p12File: null, extracted: null };

  function toast(message) {
    const el = $('toast');
    el.textContent = message;
    el.classList.add('show');
    window.clearTimeout(toast.timer);
    toast.timer = window.setTimeout(() => el.classList.remove('show'), 2800);
  }

  function showResult(id, kind, title, body, html = false) {
    const el = $(id);
    el.hidden = false;
    el.className = `result-box ${kind || ''}`.trim();
    el.innerHTML = '';
    const heading = document.createElement('div');
    heading.className = 'result-title';
    heading.textContent = title;
    el.appendChild(heading);
    const content = document.createElement('div');
    if (html) content.innerHTML = body;
    else content.textContent = body;
    el.appendChild(content);
    return el;
  }

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  function requireForge() {
    if (!window.forge) throw new Error('Cryptography library did not load. Connect to the internet and reload this page.');
    return window.forge;
  }

  async function readText(file) {
    if (!file) throw new Error('Please choose the required file.');
    return await file.text();
  }

  async function readBinary(file) {
    if (!file) throw new Error('Please choose a P12/PFX file.');
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, Math.min(i + chunk, bytes.length)));
    }
    return binary;
  }

  function parseCertificates(pemText, sourceName = 'certificate input') {
    const forge = requireForge();
    const blocks = String(pemText).match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
    if (!blocks.length) throw new Error(`${sourceName}: no PEM X.509 certificate was found.`);
    return blocks.map((block, index) => {
      try { return forge.pki.certificateFromPem(block); }
      catch (error) { throw new Error(`${sourceName}: certificate ${index + 1} could not be parsed (${error.message}).`); }
    });
  }

  function parsePrivateKey(pemText, password) {
    const forge = requireForge();
    let key = null;
    try { key = forge.pki.privateKeyFromPem(pemText); } catch (_) { /* try encrypted RSA PEM below */ }
    if (!key && password) {
      try { key = forge.pki.decryptRsaPrivateKey(pemText, password); } catch (_) { /* report below */ }
    }
    if (!key) {
      if (/BEGIN ENCRYPTED PRIVATE KEY/.test(pemText)) {
        throw new Error('This encrypted PKCS#8 key could not be opened by this browser build. Decrypt it locally to an RSA PEM key first, then import it.');
      }
      if (/BEGIN EC PRIVATE KEY/.test(pemText)) {
        throw new Error('EC private keys are not supported in this version. Use an RSA PKCS#8 or PKCS#1 private key.');
      }
      throw new Error('Private key could not be parsed. Check that it is an RSA PEM key and that its password is correct.');
    }
    if (!key.n || !key.e || !key.d) throw new Error('This key is not a supported RSA private key.');
    return key;
  }

  function publicKeyMatches(privateKey, certificate) {
    const forge = requireForge();
    try {
      const data = 'GAMAV-P12-PFX-KEY-MATCH-CHECK-v1';
      const md = forge.md.sha256.create();
      md.update(data, 'utf8');
      const signature = privateKey.sign(md);
      const verifyMd = forge.md.sha256.create();
      verifyMd.update(data, 'utf8');
      return certificate.publicKey.verify(verifyMd.digest().bytes(), signature);
    } catch (_) { return false; }
  }

  function nameString(dn) {
    if (!dn || !Array.isArray(dn.attributes)) return '(unknown)';
    return dn.attributes.map((a) => `${a.shortName || a.name || a.type}=${a.value}`).join(', ') || '(empty)';
  }

  function canonicalName(dn) {
    if (!dn || !Array.isArray(dn.attributes)) return '';
    return dn.attributes.map((a) => `${a.type || a.name}=${String(a.value).toLowerCase()}`).sort().join('|');
  }

  function isSelfSigned(cert) {
    try {
      return canonicalName(cert.subject) === canonicalName(cert.issuer) && cert.verify(cert.publicKey);
    } catch (_) { return false; }
  }

  function getExtension(cert, name) {
    try { return cert.getExtension(name); } catch (_) { return null; }
  }

  function certificateFingerprint(cert) {
    const forge = requireForge();
    const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
    const md = forge.md.sha256.create();
    md.update(der);
    return md.digest().toHex().toUpperCase().match(/.{1,2}/g).join(':');
  }

  function certInfo(cert, role) {
    const bc = getExtension(cert, 'basicConstraints');
    const ku = getExtension(cert, 'keyUsage');
    return {
      role,
      subject: nameString(cert.subject),
      issuer: nameString(cert.issuer),
      serial: (cert.serialNumber || '').replace(/^0+/, '') || cert.serialNumber || '(not set)',
      notBefore: cert.validity.notBefore.toISOString(),
      notAfter: cert.validity.notAfter.toISOString(),
      isCA: !!(bc && bc.cA),
      pathLen: bc && bc.pathLenConstraint !== undefined ? String(bc.pathLenConstraint) : 'Not set',
      keyUsage: ku ? [ku.digitalSignature && 'digitalSignature', ku.nonRepudiation && 'nonRepudiation', ku.keyCertSign && 'keyCertSign', ku.cRLSign && 'cRLSign', ku.keyEncipherment && 'keyEncipherment'].filter(Boolean).join(', ') || 'Other / not set' : 'Not set',
      fingerprint: certificateFingerprint(cert),
      expired: cert.validity.notAfter < new Date(),
      notYetValid: cert.validity.notBefore > new Date()
    };
  }

  function orderChain(leaf, otherCerts) {
    const remaining = otherCerts.slice();
    const ordered = [];
    const links = [];
    let current = leaf;
    let safety = 0;
    while (safety++ < otherCerts.length + 2) {
      const currentIssuer = canonicalName(current.issuer);
      if (canonicalName(current.subject) === currentIssuer && isSelfSigned(current)) {
        links.push({ from: current, to: current, ok: true, self: true });
        break;
      }
      const index = remaining.findIndex((candidate) => canonicalName(candidate.subject) === currentIssuer);
      if (index < 0) break;
      const issuer = remaining.splice(index, 1)[0];
      let ok = false;
      try { ok = current.verify(issuer.publicKey); } catch (_) { ok = false; }
      links.push({ from: current, to: issuer, ok, self: false });
      ordered.push(issuer);
      current = issuer;
      if (!ok) break;
    }
    return { ordered, links, remaining, reachedSelfSignedRoot: isSelfSigned(current) };
  }

  function collectPackageInputs() {
    const keyFile = $('keyFile').files[0];
    const certFile = $('certFile').files[0];
    const chainFiles = Array.from($('chainFiles').files || []);
    if (!keyFile || !certFile) throw new Error('Choose both a private key and the signer certificate.');
    return { keyFile, certFile, chainFiles };
  }

  async function inspectPackageInputs() {
    const forge = requireForge();
    const { keyFile, certFile, chainFiles } = collectPackageInputs();
    const keyText = await readText(keyFile);
    const signerText = await readText(certFile);
    const key = parsePrivateKey(keyText, $('keyPassword').value);
    const signer = parseCertificates(signerText, 'Signer certificate')[0];
    if (!publicKeyMatches(key, signer)) {
      throw new Error('PRIVATE KEY / CERTIFICATE MISMATCH: this private key does not match the signer certificate public key. No P12 was created.');
    }

    const all = [];
    const seen = new Set([certificateFingerprint(signer)]);
    for (const file of chainFiles) {
      const certs = parseCertificates(await readText(file), file.name);
      for (const cert of certs) {
        const fp = certificateFingerprint(cert);
        if (!seen.has(fp)) { seen.add(fp); all.push(cert); }
      }
    }
    const sorted = orderChain(signer, all);
    const now = new Date();
    const signerInfo = certInfo(signer, 'Signer');
    const issues = [];
    if (signerInfo.expired) issues.push('Signer certificate is expired.');
    if (signerInfo.notYetValid) issues.push('Signer certificate is not yet valid.');
    if (signerInfo.isCA) issues.push('Signer certificate has CA:TRUE; expected an end-entity certificate with CA:FALSE.');
    for (const link of sorted.links) if (!link.ok) issues.push('A certificate issuer signature link failed verification.');
    if (sorted.remaining.length) issues.push(`${sorted.remaining.length} supplied chain certificate(s) could not be linked to the signer path. They will not be silently treated as trusted.`);
    if (!sorted.reachedSelfSignedRoot) issues.push('A self-signed Root CA was not found in the supplied chain. The bundle can still be created with a partial chain.');
    const includeRoot = $('includeRoot').checked;
    let certsForP12 = [signer, ...sorted.ordered];
    if (!includeRoot) certsForP12 = certsForP12.filter((cert) => !isSelfSigned(cert));
    // Keep unrelated certificates in the P12 as additional certs, but retain a visible warning.
    if (sorted.remaining.length) certsForP12 = certsForP12.concat(sorted.remaining);
    return { key, signer, certsForP12, allChain: all, sorted, signerInfo, issues, keyFile, certFile, now };
  }

  function renderPackageCheck(data) {
    const html = `<ul>
      <li>Private key matches signer certificate: <b>YES</b></li>
      <li>Signer: <b>${escapeHtml(data.signerInfo.subject)}</b></li>
      <li>Chain certificates supplied: <b>${data.allChain.length}</b></li>
      <li>Certificates to include: <b>${data.certsForP12.length}</b></li>
      <li>Issuer chain reaches a self-signed Root: <b>${data.sorted.reachedSelfSignedRoot ? 'YES' : 'NO'}</b></li>
      ${data.issues.map((issue) => `<li>${escapeHtml(issue)}</li>`).join('')}
    </ul>`;
    showResult('packageResult', data.issues.length ? 'warning-result' : '', data.issues.length ? 'Input check completed with warnings' : 'Input check passed', html, true);
    $('packageButton').disabled = false;
  }

  async function packageP12() {
    try {
      const forge = requireForge();
      const pass = $('pfxPassword').value;
      if (pass.length < 12) throw new Error('Use a container password with at least 12 characters.');
      if (pass !== $('confirmPassword').value) throw new Error('The container passwords do not match.');
      const data = await inspectPackageInputs();
      const algorithm = document.querySelector('input[name="preset"]:checked').value === '3des' ? '3des' : 'aes256';
      const friendlyName = $('friendlyName').value.trim() || 'GAMAV Certificate Identity';
      const asn1 = forge.pkcs12.toPkcs12Asn1(data.key, data.certsForP12, pass, { algorithm, friendlyName });
      const der = forge.asn1.toDer(asn1).getBytes();
      const bytes = new Uint8Array(der.length);
      for (let i = 0; i < der.length; i++) bytes[i] = der.charCodeAt(i);
      const ext = $('fileExtension').value;
      const blob = new Blob([bytes], { type: 'application/x-pkcs12' });
      const url = URL.createObjectURL(blob);
      const base = (friendlyName.replace(/[^a-z0-9-_]+/gi, '-').replace(/^-+|-+$/g, '') || 'GAMAV-Certificate').slice(0, 60);
      const link = document.createElement('a');
      link.href = url; link.download = `${base}.${ext}`; link.textContent = `Download ${base}.${ext}`; link.className = 'download-link';
      const box = showResult('packageResult', data.issues.length ? 'warning-result' : '', 'P12 / PFX created', `The PKCS#12 container was generated in this browser. It contains ${data.certsForP12.length} certificate(s) and the matching signer private key.`, false);
      const p = document.createElement('p'); p.textContent = `Preset: ${algorithm === 'aes256' ? 'AES-256' : 'Triple-DES compatibility'} · File size: ${bytes.length.toLocaleString()} bytes`;
      box.appendChild(p); box.appendChild(link);
      if (data.issues.length) {
        const ul = document.createElement('ul'); data.issues.forEach((issue) => { const li = document.createElement('li'); li.textContent = issue; ul.appendChild(li); }); box.appendChild(ul);
      }
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      toast('P12/PFX created locally. Keep it private.');
    } catch (error) {
      $('packageButton').disabled = true;
      showResult('packageResult', 'error', 'Could not create P12 / PFX', error.message || String(error));
    }
  }

  function downloadText(filename, text, mime = 'application/x-pem-file') {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }

  function findP12Key(p12) {
    const forge = requireForge();
    const keyTypes = [forge.pki.oids.pkcs8ShroudedKeyBag, forge.pki.oids.keyBag];
    for (const type of keyTypes) {
      const bags = p12.getBags({ bagType: type });
      const list = bags[type] || [];
      for (const bag of list) if (bag.key) return bag.key;
    }
    return null;
  }

  function findP12Certificates(p12) {
    const forge = requireForge();
    const bags = p12.getBags({ bagType: forge.pki.oids.certBag });
    return (bags[forge.pki.oids.certBag] || []).map((bag) => bag.cert).filter(Boolean);
  }

  function keyToPem(key) {
    const forge = requireForge();
    try { return forge.pki.privateKeyToPem(key); }
    catch (_) { throw new Error('The extracted key format cannot be exported as an RSA PEM key by this version.'); }
  }

  function cardHtml(info, index) {
    return `<article class="cert-detail-card">
      <div class="cert-detail-head"><b>${escapeHtml(info.role)} · Certificate ${index + 1}</b><small>${info.isCA ? 'CA CERTIFICATE' : 'END-ENTITY / SIGNER'}</small></div>
      <table class="detail-table"><tbody>
        <tr><td>Subject</td><td>${escapeHtml(info.subject)}</td></tr>
        <tr><td>Issuer</td><td>${escapeHtml(info.issuer)}</td></tr>
        <tr><td>Serial</td><td>${escapeHtml(info.serial)}</td></tr>
        <tr><td>Valid from</td><td>${escapeHtml(info.notBefore)}</td></tr>
        <tr><td>Valid until</td><td>${escapeHtml(info.notAfter)}</td></tr>
        <tr><td>CA</td><td>${info.isCA ? 'Yes' : 'No'}</td></tr>
        <tr><td>Path length</td><td>${escapeHtml(info.pathLen)}</td></tr>
        <tr><td>Key usage</td><td>${escapeHtml(info.keyUsage)}</td></tr>
        <tr><td>SHA-256 fingerprint</td><td>${escapeHtml(info.fingerprint)}</td></tr>
        <tr><td>Validity status</td><td>${info.expired ? 'EXPIRED' : info.notYetValid ? 'NOT YET VALID' : 'Within validity dates'}</td></tr>
      </tbody></table>
      <div class="cert-actions"><button class="mini-button" data-export-cert="${index}" type="button">Download certificate PEM</button></div>
    </article>`;
  }

  async function inspectP12() {
    try {
      const forge = requireForge();
      const file = $('p12File').files[0];
      const password = $('extractPassword').value;
      if (!file) throw new Error('Choose a .p12 or .pfx file first.');
      if (!password && password !== '') throw new Error('Enter the P12/PFX password.');
      const binary = await readBinary(file);
      let asn1;
      try { asn1 = forge.asn1.fromDer(forge.util.createBuffer(binary), false); }
      catch (error) { throw new Error(`The file is not a readable DER-encoded PKCS#12 container: ${error.message}`); }
      let p12;
      try { p12 = forge.pkcs12.pkcs12FromAsn1(asn1, false, password); }
      catch (error) {
        const msg = String(error.message || error);
        if (/mac|password|decrypt|bad decrypt|pkcs12/i.test(msg)) throw new Error('Could not open the P12/PFX. The password may be incorrect, or this file may use an unsupported PKCS#12 encryption format.');
        throw new Error(`P12/PFX could not be decoded: ${msg}`);
      }
      const key = findP12Key(p12);
      const certs = findP12Certificates(p12);
      if (!certs.length) throw new Error('The P12/PFX does not contain any readable X.509 certificates.');
      let leaf = null;
      if (key) leaf = certs.find((cert) => publicKeyMatches(key, cert)) || null;
      const chain = leaf ? orderChain(leaf, certs.filter((cert) => cert !== leaf)) : { ordered: certs, links: [], remaining: [], reachedSelfSignedRoot: false };
      const ordered = leaf ? [leaf, ...chain.ordered, ...chain.remaining] : certs;
      const unique = [];
      const seen = new Set();
      ordered.forEach((cert) => { const fp = certificateFingerprint(cert); if (!seen.has(fp)) { seen.add(fp); unique.push(cert); } });
      state.extracted = { p12, key, certs: unique, leaf, chain, fileName: file.name };
      const details = $('extractDetails'); details.hidden = false; details.innerHTML = '';
      const summary = document.createElement('div');
      summary.className = 'notice ' + (key && leaf ? 'info' : 'warning');
      summary.innerHTML = `<span class="notice-icon">i</span><div><b>${key ? (leaf ? 'Signer identity found' : 'Private key found, matching certificate not found') : 'No supported private key found'}</b><p>${certs.length} certificate(s) found. ${leaf ? 'The end-entity certificate was identified by matching its public key to the private key.' : 'The identity certificate could not be identified by key matching.'} ${chain.reachedSelfSignedRoot ? 'A self-signed root certificate is present.' : 'A complete self-signed root path was not identified.'}</p></div>`;
      details.appendChild(summary);
      const certWrap = document.createElement('div');
      unique.forEach((cert, index) => {
        let role = 'Additional chain';
        if (leaf && cert === leaf) role = 'Signer';
        else if (isSelfSigned(cert)) role = 'Root CA';
        else if (getExtension(cert, 'basicConstraints')?.cA) role = 'Intermediate CA';
        const tmp = document.createElement('div'); tmp.innerHTML = cardHtml(certInfo(cert, role), index);
        const card = tmp.firstElementChild;
        card.querySelector('[data-export-cert]').addEventListener('click', () => {
          downloadText(`GAMAV-Certificate-${index + 1}.pem`, forge.pki.certificateToPem(cert));
        });
        certWrap.appendChild(card);
      });
      details.appendChild(certWrap);
      const actions = document.createElement('div'); actions.className = 'cert-actions';
      const chainBtn = document.createElement('button'); chainBtn.className = 'mini-button'; chainBtn.textContent = 'Download all certificates as PEM chain';
      chainBtn.addEventListener('click', () => downloadText('GAMAV-P12-CERTIFICATE-CHAIN.pem', unique.map((c) => forge.pki.certificateToPem(c)).join('\n')));
      actions.appendChild(chainBtn);
      if (key) {
        const keyBtn = document.createElement('button'); keyBtn.className = 'mini-button'; keyBtn.textContent = 'Export private key PEM…';
        keyBtn.addEventListener('click', () => {
          const ok = window.confirm('WARNING: This exports an unencrypted private key. Anyone who obtains it can use the key. Continue only if you own this key and have a secure place to store it.');
          if (!ok) return;
          downloadText('GAMAV-EXTRACTED-PRIVATE-KEY.pem', keyToPem(key), 'application/x-pem-file');
          toast('Private key exported. Protect it immediately.');
        });
        actions.appendChild(keyBtn);
      }
      details.appendChild(actions);
      showResult('extractResult', key && leaf ? '' : 'warning-result', 'P12 / PFX opened successfully', `Certificates found: ${certs.length}. Private key: ${key ? 'present' : 'not found / unsupported'}. Key-to-certificate match: ${key && leaf ? 'matched' : 'not confirmed'}.`, false);
      toast('P12/PFX inspected locally.');
    } catch (error) {
      $('extractDetails').hidden = true;
      showResult('extractResult', 'error', 'Could not inspect P12 / PFX', error.message || String(error));
    }
  }

  function setTab(which) {
    const packageMode = which === 'package';
    $('packageTab').classList.toggle('active', packageMode);
    $('extractTab').classList.toggle('active', !packageMode);
    $('packageTab').setAttribute('aria-selected', String(packageMode));
    $('extractTab').setAttribute('aria-selected', String(!packageMode));
    $('packagePanel').hidden = !packageMode;
    $('extractPanel').hidden = packageMode;
  }

  function updateChainList() {
    const files = Array.from($('chainFiles').files || []);
    $('chainCount').textContent = `${files.length} added`;
    $('chainFileName').textContent = files.length ? files.map((f) => f.name).join(', ') : 'Choose intermediate / root certificates';
    const list = $('chainList'); list.innerHTML = '';
    if (!files.length) { list.innerHTML = '<div class="empty-list">No chain certificates added yet.</div>'; return; }
    files.forEach((file) => {
      const chip = document.createElement('div'); chip.className = 'cert-chip';
      const label = document.createElement('span'); label.textContent = file.name;
      const remove = document.createElement('button'); remove.type = 'button'; remove.textContent = '×'; remove.title = 'Remove';
      // FileList is immutable; rebuild a DataTransfer without the selected item.
      remove.addEventListener('click', () => {
        const dt = new DataTransfer();
        Array.from($('chainFiles').files).filter((f) => f !== file).forEach((f) => dt.items.add(f));
        $('chainFiles').files = dt.files; updateChainList(); $('packageButton').disabled = true;
      });
      chip.append(label, remove); list.appendChild(chip);
    });
  }

  function init() {
    $('packageTab').addEventListener('click', () => setTab('package'));
    $('extractTab').addEventListener('click', () => setTab('extract'));
    $('helpButton').addEventListener('click', () => $('helpDialog').showModal());
    $('closeHelp').addEventListener('click', () => $('helpDialog').close());
    $('keyFile').addEventListener('change', (e) => { $('keyFileName').textContent = e.target.files[0]?.name || 'Choose private key PEM'; $('packageButton').disabled = true; });
    $('certFile').addEventListener('change', (e) => { $('certFileName').textContent = e.target.files[0]?.name || 'Choose signer certificate'; $('packageButton').disabled = true; });
    $('chainFiles').addEventListener('change', () => { updateChainList(); $('packageButton').disabled = true; });
    $('p12File').addEventListener('change', (e) => { $('p12FileName').textContent = e.target.files[0]?.name || 'Choose .p12 or .pfx file'; });
    document.querySelectorAll('input[name="preset"]').forEach((input) => input.addEventListener('change', () => {
      document.querySelectorAll('.preset-choice').forEach((el) => el.classList.toggle('selected', el.querySelector('input').checked));
    }));
    $('checkInputs').addEventListener('click', async () => {
      $('packageButton').disabled = true;
      try { renderPackageCheck(await inspectPackageInputs()); toast('Input checks finished.'); }
      catch (error) { showResult('packageResult', 'error', 'Input check failed', error.message || String(error)); }
    });
    $('packageButton').addEventListener('click', packageP12);
    $('inspectButton').addEventListener('click', inspectP12);
    $('keyPassword').addEventListener('input', () => { $('packageButton').disabled = true; });
  }

  document.addEventListener('DOMContentLoaded', init);
})();

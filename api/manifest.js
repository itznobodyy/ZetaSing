module.exports = (req, res) => {
  const { ipa, bid, name, ver, icon } = req.query;
  if (!ipa || !/^https:\/\//.test(ipa)) { res.status(400).send('ipa requerido'); return; }

  const esc = s => String(s || '').replace(/[&<>"]/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;' }[c]));
  const origin = 'https://' + (req.headers['x-forwarded-host'] || req.headers.host);
  const img = icon && /^https:\/\//.test(icon) ? icon : origin + '/img/icon.png';

  const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>items</key><array><dict>
<key>assets</key><array>
<dict><key>kind</key><string>software-package</string><key>url</key><string>${esc(ipa)}</string></dict>
<dict><key>kind</key><string>display-image</string><key>url</key><string>${esc(img)}</string></dict>
<dict><key>kind</key><string>full-size-image</string><key>url</key><string>${esc(img)}</string></dict>
</array>
<key>metadata</key><dict>
<key>bundle-identifier</key><string>${esc(bid)}</string>
<key>bundle-version</key><string>${esc(ver || '1')}</string>
<key>kind</key><string>software</string>
<key>title</key><string>${esc(name || 'App')}</string>
</dict></dict></array></dict></plist>`;

  res.setHeader('Content-Type', 'application/x-plist; charset=utf-8');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.status(200).send(plist);
};

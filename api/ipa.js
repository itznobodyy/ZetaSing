const UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1';

module.exports = async (req, res) => {
  const u = req.query.u;
  if (!u || !/^https:\/\//.test(u)) { res.status(400).send('url requerida'); return; }
  try {
    const r = await fetch(u, { headers: { 'User-Agent': UA } });
    if (!r.ok) { res.status(502).send('origen ' + r.status); return; }
    const buf = Buffer.from(await r.arrayBuffer());
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', 'attachment; filename="app.ipa"');
    res.setHeader('Content-Length', buf.length);
    res.setHeader('Cache-Control', 'public, max-age=3600');
    res.status(200).send(buf);
  } catch (e) {
    res.status(502).send('error de proxy');
  }
};

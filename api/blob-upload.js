const { handleUpload } = require('@vercel/blob/client');

module.exports = async (req, res) => {
  if (req.method !== 'POST') { res.status(405).json({ error: 'POST' }); return; }
  try {
    const out = await handleUpload({
      body: req.body,
      request: req,
      onBeforeGenerateToken: async () => ({
        allowedContentTypes: ['application/octet-stream', 'application/xml', 'image/png', 'image/jpeg', 'application/zip'],
        maximumSizeInBytes: 400 * 1024 * 1024,
        addRandomSuffix: true
      }),
      onUploadCompleted: async () => {}
    });
    res.status(200).json(out);
  } catch (e) {
    res.status(400).json({ error: e.message || 'upload error' });
  }
};

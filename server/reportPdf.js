import PDFDocument from 'pdfkit';

const colors = {
  ink: '#152536',
  muted: '#64748b',
  line: '#dce4ec',
  navy: '#102538',
  teal: '#0f9f92',
  green: '#15803d',
  amber: '#b45309',
  red: '#b91c1c',
  violet: '#6d4cc3',
  white: '#ffffff',
};

function parseSummary(value) {
  try {
    const parsed = typeof value === 'string' ? JSON.parse(value) : value || {};
    return parsed.summary || {};
  } catch {
    return {};
  }
}

function statusColor(status) {
  if (['completed', 'simulated'].includes(status)) return colors.green;
  if (['skipped', 'queued'].includes(status)) return colors.muted;
  if (status === 'running') return colors.violet;
  return colors.red;
}

export function createScanReportPdf(scan, stages, liveUrls = []) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margins: { top: 46, right: 46, bottom: 58, left: 46 },
      bufferPages: true,
      info: {
        Title: `Reconnaissance report — ${scan.target}`,
        Author: 'ReconOps',
        Subject: `Scan ${scan.id}`,
      },
    });
    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('error', reject);
    doc.on('end', () => resolve(Buffer.concat(chunks)));

    const width = doc.page.width - doc.page.margins.left - doc.page.margins.right;
    const bottom = () => doc.page.height - doc.page.margins.bottom;
    const summary = parseSummary(scan.summary);
    const findingCount = Number(summary.nuclei_findings || 0) + Number(summary.header_findings || 0);
    const metrics = [
      ['Discovered hosts', summary.subdomains ?? '—'],
      ['Live URLs', summary.alive_urls ?? '—'],
      ['API candidates', summary.api_candidates ?? '—'],
      ['Findings', findingCount],
    ];

    const heading = (title, subtitle) => {
      if (doc.y + 44 > bottom()) doc.addPage();
      doc.moveDown(0.7);
      doc.fillColor(colors.ink).font('Helvetica-Bold').fontSize(14).text(title);
      if (subtitle) doc.moveDown(0.2).fillColor(colors.muted).font('Helvetica').fontSize(8).text(subtitle);
      doc.moveDown(0.55);
    };

    const drawStageHeader = () => {
      const y = doc.y;
      doc.rect(doc.page.margins.left, y, width, 22).fill(colors.navy);
      doc.fillColor(colors.white).font('Helvetica-Bold').fontSize(8)
        .text('PHASE', doc.page.margins.left + 8, y + 7, { width: 38 })
        .text('STAGE', doc.page.margins.left + 47, y + 7, { width: 175 })
        .text('STATUS', doc.page.margins.left + 225, y + 7, { width: 66 })
        .text('DETAIL', doc.page.margins.left + 294, y + 7, { width: width - 302 });
      doc.y = y + 22;
    };

    doc.rect(0, 0, doc.page.width, 190).fill(colors.navy);
    doc.rect(0, 184, doc.page.width, 6).fill(colors.teal);
    doc.fillColor('#91a9bc').font('Helvetica-Bold').fontSize(9).text('RECONOPS  /  SECURITY WORKSPACE', 46, 38, { characterSpacing: 1.1 });
    doc.fillColor(colors.white).font('Helvetica-Bold').fontSize(26).text('Reconnaissance report', 46, 74, { width: width });
    doc.fillColor('#d9e5ee').font('Helvetica').fontSize(13).text(scan.target, 46, 116, { width, height: 18, ellipsis: true });
    doc.fillColor('#b2c2d0').fontSize(9).text(`Scan #${scan.id}  ·  Generated ${new Date().toLocaleString()}`, 46, 147, { width: width });
    doc.fillColor(colors.white).font('Helvetica-Bold').fontSize(9).text(String(scan.status || 'unknown').replaceAll('_', ' ').toUpperCase(), 46, 169);

    doc.y = 215;
    doc.fillColor(colors.muted).font('Helvetica-Bold').fontSize(9).text('EXECUTIVE SUMMARY', { characterSpacing: 0.6 });
    doc.moveDown(0.8);
    const gap = 9;
    const cardWidth = (width - gap * (metrics.length - 1)) / metrics.length;
    const cardY = doc.y;
    metrics.forEach(([label, value], index) => {
      const x = doc.page.margins.left + index * (cardWidth + gap);
      doc.roundedRect(x, cardY, cardWidth, 57, 6).fill('#f1f5f9');
      doc.fillColor(colors.muted).font('Helvetica').fontSize(7).text(label.toUpperCase(), x + 9, cardY + 9, { width: cardWidth - 18 });
      doc.fillColor(colors.ink).font('Helvetica-Bold').fontSize(17).text(String(value), x + 9, cardY + 25, { width: cardWidth - 18 });
    });
    doc.y = cardY + 77;

    heading('Scan coverage', 'Inventory is limited to the configured target and recorded pipeline results.');
    const coverage = [
      ['Target', scan.target],
      ['Scan status', String(scan.status || 'unknown').replaceAll('_', ' ')],
      ['Created', scan.created_at || 'Not recorded'],
      ['Last updated', scan.updated_at || 'Not recorded'],
      ['Pipeline phases', `${stages.length} recorded`],
    ];
    coverage.forEach(([label, value]) => {
      doc.fillColor(colors.muted).font('Helvetica-Bold').fontSize(8).text(`${label}:`, { continued: true });
      doc.fillColor(colors.ink).font('Helvetica').text(` ${value}`);
    });

    heading('Pipeline stage results', 'Each phase status and its recorded completion detail.');
    drawStageHeader();
    stages.forEach((stage) => {
      const message = stage.message || 'No additional details recorded.';
      const detailX = doc.page.margins.left + 294;
      const detailWidth = width - 302;
      const detailHeight = doc.heightOfString(message, { width: detailWidth, font: 'Helvetica', fontSize: 7.5 });
      const rowHeight = Math.max(27, detailHeight + 13);
      if (doc.y + rowHeight > bottom()) {
        doc.addPage();
        drawStageHeader();
      }
      const y = doc.y;
      if (stage.phase % 2 === 0) doc.rect(doc.page.margins.left, y, width, rowHeight).fill('#f7f9fb');
      doc.fillColor(colors.muted).font('Helvetica').fontSize(8).text(String(stage.phase).padStart(2, '0'), doc.page.margins.left + 8, y + 8, { width: 38 });
      doc.fillColor(colors.ink).font('Helvetica-Bold').fontSize(7.5).text(stage.name, doc.page.margins.left + 47, y + 8, { width: 170 });
      doc.fillColor(statusColor(stage.status)).font('Helvetica-Bold').fontSize(7).text(String(stage.status || 'unknown').toUpperCase(), doc.page.margins.left + 225, y + 8, { width: 66 });
      doc.fillColor(colors.muted).font('Helvetica').fontSize(7.5).text(message, detailX, y + 7, { width: detailWidth });
      doc.moveTo(doc.page.margins.left, y + rowHeight).lineTo(doc.page.margins.left + width, y + rowHeight).strokeColor(colors.line).lineWidth(0.5).stroke();
      doc.y = y + rowHeight;
    });

    heading('Inventory summary', 'Counts are taken from the scan summary stored by the pipeline.');
    const inventory = [
      ['Discovered subdomains', summary.subdomains],
      ['DNS-resolved hosts', summary.resolved_hosts],
      ['Live HTTP URLs', summary.alive_urls],
      ['Open ports', summary.open_ports],
      ['Crawled URLs', summary.crawl_urls],
      ['JavaScript URLs', summary.js_urls],
      ['TLS metadata records', summary.tls_metadata],
      ['API endpoint candidates', summary.api_candidates],
      ['HTTP header observations', summary.header_findings],
      ['Nuclei observations', summary.nuclei_findings],
    ];
    inventory.forEach(([label, value]) => {
      if (value === undefined || value === null) return;
      if (doc.y + 18 > bottom()) doc.addPage();
      doc.fillColor(colors.ink).font('Helvetica').fontSize(8).text(label, doc.page.margins.left, doc.y, { width: width - 50, continued: true });
      doc.fillColor(colors.ink).font('Helvetica-Bold').text(String(value), { align: 'right' });
      doc.moveTo(doc.page.margins.left, doc.y + 4).lineTo(doc.page.margins.left + width, doc.y + 4).strokeColor(colors.line).lineWidth(0.4).stroke();
      doc.moveDown(0.45);
    });

    heading('Live HTTP URLs', `${liveUrls.length} URL${liveUrls.length === 1 ? '' : 's'} confirmed by httpx.`);
    if (!liveUrls.length) {
      doc.fillColor(colors.muted).font('Helvetica').fontSize(8).text('No live HTTP URLs were confirmed.', { width });
    } else {
      liveUrls.forEach((url, index) => {
        const line = `${index + 1}. ${url}`;
        const lineHeight = doc.heightOfString(line, { width, font: 'Helvetica', fontSize: 8 });
        if (doc.y + lineHeight + 5 > bottom()) doc.addPage();
        doc.fillColor(colors.ink).font('Helvetica').fontSize(8).text(line, { width, lineGap: 2 });
        doc.moveDown(0.25);
      });
    }

    const disabledStages = stages.filter((stage) => /disabled/i.test(stage.name));
    if (disabledStages.length) {
      heading('Important scope note');
      doc.fillColor(colors.amber).font('Helvetica-Bold').fontSize(9).text('Active security testing was not performed.');
      doc.moveDown(0.35);
      doc.fillColor(colors.muted).font('Helvetica').fontSize(8).text(
        'Injection, access-control, takeover, and secret checks are disabled in this project. Inventory observations are not proof of exploitability or a comprehensive security assessment.',
        { width },
      );
    }

    const range = doc.bufferedPageRange();
    for (let index = range.start; index < range.start + range.count; index += 1) {
      doc.switchToPage(index);
      const footerY = doc.page.height - 37;
      doc.moveTo(doc.page.margins.left, footerY - 8).lineTo(doc.page.width - doc.page.margins.right, footerY - 8).strokeColor(colors.line).lineWidth(0.6).stroke();
      doc.fillColor(colors.muted).font('Helvetica').fontSize(7).text(`ReconOps  ·  ${scan.target}`, doc.page.margins.left, footerY, { width: width / 2 });
      doc.text(`Page ${index + 1} of ${range.count}`, doc.page.margins.left + width / 2, footerY, { width: width / 2, align: 'right' });
    }
    doc.end();
  });
}

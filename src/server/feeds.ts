import type { EscalationEvent } from '../types.js';

const FEED_TITLE = 'Ironbark · Microsoft & GitHub SBOM Escalations';
const XML_ENTITIES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&apos;',
};

function escapeXml(str: string): string {
  return str.replace(/[&<>"']/g, (ch) => XML_ENTITIES[ch]!);
}

function normalizeEntry(e: EscalationEvent, baseUrl: string) {
  return {
    id: e.id,
    url: e.url ?? `${baseUrl}/cve/${e.cveId}`,
    title: `[${e.severity.toUpperCase()}] ${e.cveId}: ${e.title}`,
    summary: `${e.kind} via ${e.source}. In estate: ${e.inEstate ? 'yes' : 'no'} (repos: ${e.affectedRepos}, assets: ${e.affectedAssets}).`,
    occurredAt: e.occurredAt,
    tags: [e.kind, e.severity, e.source, e.inEstate ? 'in-estate' : 'catalog'],
  };
}

export function renderEscalationFeed(
  events: EscalationEvent[],
  format: 'rss' | 'atom' | 'json',
  baseUrl = 'http://127.0.0.1:8788',
): { contentType: string; body: string } {
  const entries = events.map((e) => normalizeEntry(e, baseUrl));

  if (format === 'json') {
    return {
      contentType: 'application/feed+json; charset=utf-8',
      body: JSON.stringify(
        {
          version: 'https://jsonfeed.org/version/1.1',
          title: FEED_TITLE,
          home_page_url: baseUrl,
          feed_url: `${baseUrl}/v1/feed?format=json`,
          items: entries.map((e) => ({
            id: e.id,
            url: e.url,
            title: e.title,
            content_text: e.summary,
            date_published: e.occurredAt,
            tags: e.tags,
          })),
        },
        null,
        2,
      ),
    };
  }

  if (format === 'atom') {
    const updated = entries[0]?.occurredAt ?? new Date().toISOString();
    const xmlEntries = entries
      .map(
        (e) =>
          `  <entry>\n    <id>${escapeXml(e.id)}</id>\n    <title>${escapeXml(e.title)}</title>\n    <link href="${escapeXml(e.url)}" />\n    <updated>${escapeXml(e.occurredAt)}</updated>\n    <summary>${escapeXml(e.summary)}</summary>\n  </entry>`,
      )
      .join('\n');

    return {
      contentType: 'application/atom+xml; charset=utf-8',
      body: `<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">\n  <title>${escapeXml(FEED_TITLE)}</title>\n  <id>${escapeXml(`${baseUrl}/v1/feed`)}</id>\n  <updated>${escapeXml(updated)}</updated>\n${xmlEntries}\n</feed>`,
    };
  }

  const rssItems = entries
    .map(
      (e) =>
        `    <item>\n      <guid isPermaLink="false">${escapeXml(e.id)}</guid>\n      <title>${escapeXml(e.title)}</title>\n      <link>${escapeXml(e.url)}</link>\n      <pubDate>${new Date(e.occurredAt).toUTCString()}</pubDate>\n      <description>${escapeXml(e.summary)}</description>\n    </item>`,
    )
    .join('\n');

  return {
    contentType: 'application/rss+xml; charset=utf-8',
    body: `<?xml version="1.0" encoding="utf-8"?>\n<rss version="2.0">\n  <channel>\n    <title>${escapeXml(FEED_TITLE)}</title>\n    <link>${escapeXml(baseUrl)}</link>\n    <description>Real-time SBOM vulnerability escalations across MSRC, CISA KEV, pwn.watch, cve.now, and SecurityContext</description>\n${rssItems}\n  </channel>\n</rss>`,
  };
}

export interface ParsedFeedItem {
  id: string;
  title: string;
  description: string;
  link?: string;
  publishedAt: string;
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&#(\d+);/g, (_, num) => String.fromCharCode(Number(num)))
    .replace(/\s+/g, ' ')
    .trim();
}

function extractTag(block: string, tagName: string): string {
  const regex = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const match = block.match(regex);
  return match ? decodeHtmlEntities(match[1]) : '';
}

function extractAtomLink(block: string): string | undefined {
  const hrefMatch = block.match(/<link[^>]+href=["']([^"']+)["'][^>]*>/i);
  if (hrefMatch) return hrefMatch[1].trim();
  const plain = extractTag(block, 'link');
  return plain || undefined;
}

function normalizeDate(raw: string): string {
  if (!raw) return new Date().toISOString();
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return new Date().toISOString();
  return parsed.toISOString();
}

export function parseRssOrAtomXml(xml: string, limit = 25): ParsedFeedItem[] {
  const items: ParsedFeedItem[] = [];
  if (!xml || typeof xml !== 'string') return items;

  // Match RSS <item> blocks
  const rssMatches = xml.match(/<item(?:\s[^>]*)?>[\s\S]*?<\/item>/gi) ?? [];
  if (rssMatches.length > 0) {
    for (const block of rssMatches.slice(0, limit)) {
      const title = extractTag(block, 'title');
      if (!title) continue;
      const description =
        extractTag(block, 'description') ||
        extractTag(block, 'content:encoded') ||
        title;
      const link = extractTag(block, 'link') || undefined;
      const guid = extractTag(block, 'guid') || link || title;
      const pubDate =
        extractTag(block, 'pubDate') ||
        extractTag(block, 'dc:date') ||
        extractTag(block, 'updated');

      items.push({
        id: guid,
        title,
        description,
        link,
        publishedAt: normalizeDate(pubDate),
      });
    }
    return items;
  }

  // Match Atom <entry> blocks
  const atomMatches = xml.match(/<entry(?:\s[^>]*)?>[\s\S]*?<\/entry>/gi) ?? [];
  for (const block of atomMatches.slice(0, limit)) {
    const title = extractTag(block, 'title');
    if (!title) continue;
    const description =
      extractTag(block, 'summary') || extractTag(block, 'content') || title;
    const link = extractAtomLink(block);
    const id = extractTag(block, 'id') || link || title;
    const pubDate =
      extractTag(block, 'updated') || extractTag(block, 'published');

    items.push({
      id,
      title,
      description,
      link,
      publishedAt: normalizeDate(pubDate),
    });
  }

  return items;
}

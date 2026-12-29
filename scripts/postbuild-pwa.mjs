import fs from 'node:fs';
import path from 'node:path';

const distDir = path.resolve('dist');
const publicDir = path.resolve('public');
const indexPath = path.join(distDir, 'index.html');

if (!fs.existsSync(indexPath)) {
  console.error('dist/index.html not found. Run expo export --platform web first.');
  process.exit(1);
}

// 1. Copy public/ PWA files into dist/
if (fs.existsSync(publicDir)) {
  for (const file of fs.readdirSync(publicDir)) {
    fs.copyFileSync(path.join(publicDir, file), path.join(distDir, file));
  }
}

// 2. Inject iPhone PWA meta tags, dark launch background, and Service Worker into dist/index.html
let html = fs.readFileSync(indexPath, 'utf8');

// Ensure relative asset paths so GitHub Pages subpath (/secupoche/) always resolves cleanly
html = html
  .replace(/href="\/favicon\.ico"/g, 'href="./favicon.ico"')
  .replace(/src="\/_expo\//g, 'src="./_expo/')
  .replace(/href="\/_expo\//g, 'href="./_expo/');

const pwaHeadTags = `
  <title>SecuPoche</title>
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover" />
  <meta name="theme-color" content="#090F1C" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="SecuPoche" />
  <link rel="manifest" href="./manifest.json" />
  <link rel="apple-touch-icon" sizes="180x180" href="./apple-touch-icon.png" />
  <style>
    html, body, #root {
      background-color: #090F1C;
      margin: 0;
      padding: 0;
      height: 100%;
      overscroll-behavior-y: none;
    }
    body {
      padding-top: env(safe-area-inset-top);
      padding-bottom: env(safe-area-inset-bottom);
      box-sizing: border-box;
    }
  </style>
`;

const swScript = `
  <script>
    if ('serviceWorker' in navigator) {
      window.addEventListener('load', function () {
        var refreshing = false;
        navigator.serviceWorker.addEventListener('controllerchange', function () {
          if (refreshing) return;
          refreshing = true;
          window.location.reload();
        });
        navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' })
          .then(function (reg) { reg.update().catch(function () {}); })
          .catch(function () {});
      });
    }
  </script>
`;

// Remove default title/viewport duplicates if present
html = html.replace(/<title>[\s\S]*?<\/title>/i, '');
html = html.replace(/<meta name="viewport"[^>]*>/i, '');
html = html.replace('</head>', `${pwaHeadTags}</head>`);
html = html.replace('</body>', `${swScript}</body>`);

fs.writeFileSync(indexPath, html, 'utf8');

// 3. Rewrite absolute /assets/ paths inside exported JS bundle to relative ./assets/ for GitHub Pages subpath
const jsDir = path.join(distDir, '_expo', 'static', 'js', 'web');
if (fs.existsSync(jsDir)) {
  for (const file of fs.readdirSync(jsDir)) {
    if (file.endsWith('.js')) {
      const fullPath = path.join(jsDir, file);
      const content = fs.readFileSync(fullPath, 'utf8');
      const patched = content.replace(/"\/assets\//g, '"./assets/');
      fs.writeFileSync(fullPath, patched, 'utf8');
    }
  }
}

// 4. Add .nojekyll so GitHub Pages serves _expo/ directory cleanly
fs.writeFileSync(path.join(distDir, '.nojekyll'), '');

console.log('PWA post-build complete: iOS meta tags, Service Worker, relative paths, and .nojekyll ready.');

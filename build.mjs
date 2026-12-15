import {readFileSync,writeFileSync} from 'node:fs';
import {gzipSync} from 'node:zlib';
const read=p=>readFileSync(p,'utf8');
const html=read('app.html').replace(/<link rel="(manifest|icon|apple-touch-icon)".*>/g,'')
 .replace('./cronograma-192.png?v=13','data:image/png;base64,'+readFileSync('cronograma-192.png').toString('base64'));
const packed=gzipSync(html).toString('base64');
writeFileSync('bundle.js',read('worker.js').replace('/*APP*/""',()=>JSON.stringify(packed)).replace('/*LOGIN*/""',()=>JSON.stringify(read('accounts-test.html').trim())));

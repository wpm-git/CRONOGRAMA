import {readFileSync,writeFileSync} from 'node:fs';
import {gzipSync} from 'node:zlib';
const read=p=>readFileSync(p,'utf8');
const manifest=JSON.parse(read('manifest.webmanifest'));
manifest.start_url='/';
const assets={
 '/manifest.webmanifest':['application/manifest+json',JSON.stringify(manifest)],
 '/service-worker.js':['text/javascript',read('pwa-worker.js')]
};
for(const {src} of manifest.icons){
 const path=new URL(src,'https://localhost').pathname;
 assets[path]=['image/png',readFileSync('.'+path).toString('base64')];
}
const packed=gzipSync(read('app.html')).toString('base64');
writeFileSync('bundle.js',read('worker.js')
 .replace('/*ASSETS*/{}',()=>JSON.stringify(assets))
 .replace('/*APP*/""',()=>JSON.stringify(packed))
 .replace('/*LOGIN*/""',()=>JSON.stringify(read('accounts-test.html').trim())));

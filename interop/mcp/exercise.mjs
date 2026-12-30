// Copyright 2026 Revetware LLC. Licensed under Apache-2.0.
// Disposable loopback interoperability fixture. No credentials are printed or passed on command lines.
import {Client, ClientCredentialsProvider, PrivateKeyJwtProvider, StreamableHTTPClientTransport} from '@modelcontextprotocol/client';
import {generateKeyPairSync, createHash, randomBytes, sign, createPublicKey, verify} from 'node:crypto';
import {mkdtempSync, writeFileSync, rmSync} from 'node:fs';
import {createServer} from 'node:net';
import {spawn, spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {join, resolve} from 'node:path';
import {once} from 'node:events';
import {setTimeout as pause} from 'node:timers/promises';
import assert from 'node:assert/strict';

if (process.argv.length !== 3) throw new Error('Provide the absolute path to the self-issued example JAR.');
const random = () => randomBytes(32).toString('base64url');
async function port() {
  const socket = createServer();
  await new Promise((ok,fail) => socket.once('error',fail).listen(0,'127.0.0.1',ok));
  const result = socket.address().port;
  await new Promise(ok => socket.close(ok));
  return result;
}
const hp = await port();
let mp = await port();
while (mp === hp) mp = await port();
const origin = 'http://127.0.0.1:'+hp, resource = 'http://127.0.0.1:'+mp+'/mcp';
const redirect = 'https://client.example/callback';
const {publicKey,privateKey} = generateKeyPairSync('rsa', {modulusLength:2048});
const tmp = mkdtempSync(join(tmpdir(), 'revetsec-mcp-'));
const secret = random(), login = random();
const settings = {DPOP:'true',FRESH_NAMESPACE:'true',ALLOW_HTTP_LOOPBACK:'true',HTTP_PORT:String(hp),MCP_PORT:String(mp),
  MACHINE_PUBLIC_JWKS:JSON.stringify({keys:[{...publicKey.export({format:'jwk'}), alg:'RS256',use:'sig',kid:'one'}]})};
for (const [key,value] of Object.entries({MACHINE:secret,LOGIN:login,CLIENT:random(),RESOURCE:random()})) {
  writeFileSync(join(tmp,key),value,{mode:0o600});
  settings[key+'_KEY_FILE'] = join(tmp,key);
}
const app=spawn('java',['-jar',resolve(process.argv[2])],{stdio:'ignore',env:{PATH:process.env.PATH,
  ...Object.fromEntries(Object.entries(settings).map(([k,v])=>['REVETSEC_ISSUER_'+k,v]))}});
const seen = new Set(), partitions = new Set();
// A separate implementation, using only Node crypto and the issuer's public metadata.
async function proofClient() {
  const pair = generateKeyPairSync('ec', {namedCurve:'prime256v1'});
  const {crv,kty,x,y} = pair.publicKey.export({format:'jwk'});
  const jwk = {crv,kty,x,y};
  const digest = value => createHash('sha256').update(value,'ascii').digest('base64url');
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  function proof(htu, token) {
    const header = {typ:'dpop+jwt', alg:'ES256', jwk};
    const claims = {htm:'POST', htu, iat:Math.floor(Date.now()/1000), jti:random()};
    if (token) claims.ath = digest(token);
    const input = encode(header)+'.'+encode(claims);
    const signature = sign('sha256', Buffer.from(input), {key:pair.privateKey,dsaEncoding:'ieee-p1363'});
    return input+'.'+signature.toString('base64url');
  }
  const endpoint = origin+'/token';
  const issued = await fetch(endpoint, {method:'POST', redirect:'error', headers:{
    authorization:'Basic '+Buffer.from('demo-machine:'+secret).toString('base64'), dpop:proof(endpoint)
  }, body:new URLSearchParams({grant_type:'client_credentials',resource,scope:'mcp:discover mcp:whoami'})});
  assert.equal(issued.status,200,'machine token');
  const {access_token:token, token_type:type} = await issued.json();
  assert.equal(type,'DPoP');
  const [header, payload, signature] = token.split('.');
  const decode = value => JSON.parse(Buffer.from(value, 'base64url'));
  const kid = decode(header).kid;
  const metadata = await (await fetch(origin+'/.well-known/oauth-authorization-server',{redirect:'error'})).json();
  assert.equal(new URL(metadata.jwks_uri).origin,origin);
  const {keys} = await (await fetch(metadata.jwks_uri,{redirect:'error'})).json();
  const key = createPublicKey({key:keys.find(item => item.kid === kid),format:'jwk'});
  assert.equal(decode(header).alg,'RS256');
  assert.ok(verify('sha256',Buffer.from(header+'.'+payload),key,Buffer.from(signature,'base64url')));
  const claims = decode(payload);
  assert.ok(claims.iss === origin && [claims.aud].flat().includes(resource));
  assert.ok(claims.cnf.jkt === digest(JSON.stringify(jwk)));
  const call = async signed => fetch(resource, {method:'POST',redirect:'error',headers:{
    accept:'application/json, text/event-stream','content-type':'application/json','MCP-Protocol-Version':'2025-11-25',
    authorization:'DPoP '+token, dpop:signed
  }, body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'whoami',arguments:{}}})});
  const response = await call(proof(resource,token));
  assert.equal(response.status,200,'MCP proof admission');
  assert.ok((await response.text()).includes('(client)'));
  const mismatch = await call(proof(resource+'-other',token));
  assert.equal(mismatch.status,401);
  assert.match(mismatch.headers.get('www-authenticate'),/^DPoP /i);
  console.log('Node ES256 client, issuer signature, key binding and resource target passed');
}

async function machine(provider) {
  const client = new Client({name:'local-example',version:'1.0'});
  let phase='connection';
  try {
    const transport = new StreamableHTTPClientTransport(new URL(resource), {authProvider:provider,
      fetch:async (url, init)=>{
        const target = new URL(url.url ?? url);
        assert.ok([origin, new URL(resource).origin].includes(target.origin));
        const result = await fetch(url,init);
        const entry=target.pathname+' '+result.status;
        if(!seen.has(entry)) console.log(entry);
        seen.add(entry);
        return result;
      }});
    await client.connect(transport);
    phase='list';
    const list=await client.listTools();
    assert.ok(list.tools.some(t=>t.name==='whoami'));
    phase='call';
    const tool=await client.callTool({name:'whoami',arguments:{}});
    assert.ok(!tool.isError && tool.content[0].text.includes('(client)'));
    partitions.add(tool.content[0].text.split(' (client)')[0]);
    console.log(provider.constructor.name+' passed');
  } catch (e) {
    console.error(provider.constructor.name,phase,e.name);
    throw e;
  } finally { await client.close(); }
}
async function user() {
  const verifier = random(), state = random();
  const query=new URLSearchParams({response_type:'code',client_id:'demo-public',redirect_uri:redirect,
    scope:'mcp:discover mcp:whoami',resource,state,code_challenge_method:'S256',
    code_challenge:createHash('sha256').update(verifier).digest('base64url')});
  let cookie;
  const run=async(path, params, status)=>{
    const response=await fetch(origin+path,{redirect:'manual',headers:{...(cookie?{cookie}:{}),...(params?{Origin:origin,'Content-Type':'application/x-www-form-urlencoded'}:{})},
      ...(params?{method:'POST',body:new URLSearchParams(params)}:{})});
    console.log(path.split('?')[0], response.status); assert.equal(response.status,status,path.split('?')[0]);
    if(response.headers.has('set-cookie')) cookie=response.headers.get('set-cookie').split(';')[0];
    return response;
  };
  const readForm=async path=>{
    const html=await (await run(path,null,200)).text();
    return Object.fromEntries(['csrf','flow'].map(name=>[name,html.match(new RegExp("name='"+name+"' value='([^']+)'"))[1]]));
  };
  await run('/authorize?'+query,null,200);
  await run('/session?'+query,{begin:'1'},303);
  await run('/login',{...await readForm('/authorize?'+query),key:login},303);
  const approved=await run('/consent',{...await readForm('/consent'),decision:'approve'},303);
  const reply=new URL(approved.headers.get('location'));
  assert.ok(reply.href.startsWith(redirect+'?') && reply.searchParams.get('state')===state);
  const tokens=await (await run('/token',{grant_type:'authorization_code',client_id:'demo-public',
    code:reply.searchParams.get('code'),code_verifier:verifier,redirect_uri:redirect,resource},200)).json();
  assert.ok(tokens.access_token);
  const config=join(tmp,'mcp.json');
  writeFileSync(config,JSON.stringify({mcpServers:{example:{url:resource,type:'http',headers:{Authorization:'Bearer '+tokens.access_token}}}}),{mode:0o600});
  const tool=fileURLToPath(new URL('./node_modules/.bin/mcp-inspector',import.meta.url));
  const cli=spawnSync(tool,['--cli','--config',config,'--server','example','--method','tools/call','--tool-name','whoami'],
    {env:{PATH:process.env.PATH,HOME:tmp,MCP_INSPECTOR_SECRET_STORE:'memory'},timeout:20000,encoding:'utf8'});
  assert.equal(cli.status,0,'inspector command');
  assert.ok(cli.stdout.includes('(user)'),'user call');
  console.log('Inspector user call passed');
}
try {
  for (let i=0; i<100; ++i) {
    if(app.exitCode!==null) throw new Error('startup');
    try { if((await fetch(origin+'/.well-known/oauth-authorization-server')).ok) break; }catch{}
    await pause(100);
  }
  await machine(new ClientCredentialsProvider({clientId:'demo-machine',clientSecret:secret,expectedIssuer:origin}));
  await machine(new PrivateKeyJwtProvider({clientId:'demo-signer',privateKey:privateKey.export({type:'pkcs8',format:'pem'}),
    algorithm:'RS256',expectedIssuer:origin,jwtLifetimeSeconds:60}));
  assert.equal(partitions.size,2,'distinct machines');
  for (const row of ['/mcp 401','/.well-known/oauth-protected-resource/mcp 200',
    '/.well-known/oauth-authorization-server 200','/token 200','/mcp 200']) {
    assert.ok(seen.has(row));
  }
  await user();
  await proofClient();
} catch (e) {
  console.error('Check failed',e.name);
  process.exitCode=1;
} finally {
  if (app.exitCode === null && app.signalCode === null) {
    const ended = once(app,'close');
    app.kill();
    await ended;
  }
  rmSync(tmp,{recursive:true,force:true});
}

// Copyright 2026 Revetware LLC. Licensed under Apache-2.0.
// Test-only TLS edges on IPv6 loopback. Preserve the HTTP exchange on the IPv4 hop.
import {createServer} from 'node:tls';
import {createConnection} from 'node:net';
import {mkdtempSync, writeFileSync, readFileSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync, spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';

const dir = mkdtempSync(join(tmpdir(), 'revetsec-test-tls-'));
const passphrase = randomBytes(16).toString('hex');
const cert = join(dir,'leaf.p12'), trust = join(dir,'test.jks'), hosts = join(dir,'hosts');
const edges = [], sockets = new Set();

function keytool(...args) {
  const env = {...process.env, TEST_PASSPHRASE: passphrase};
  const run = spawnSync('keytool',[...args, '-storepass:env', 'TEST_PASSPHRASE'],{env});
  if (run.status !== 0) throw new Error('Could not create local test trust with keytool');
}

async function edge() {
  let connections = 0;
  const server = createServer({pfx: readFileSync(cert), passphrase, minVersion:'TLSv1.2'}, client => {
    const backend = createConnection({host:'127.0.0.1', port:server.address().port});
    connections++;
    for (const socket of [client,backend]) {
      sockets.add(socket);
      socket.setTimeout(15000, () => socket.destroy());
      socket.on('error', () => {client.destroy(); backend.destroy();});
      socket.on('close', () => sockets.delete(socket));
    }
    client.pipe(backend);
    backend.pipe(client);
  });
  server.listen({host:'::1', port:0, ipv6Only:true});
  await once(server,'listening');
  edges.push(server);
  return {port:server.address().port, count:() => connections};
}

try {
  writeFileSync(hosts,'::1 localhost\n');
  keytool('-genkeypair','-storetype','PKCS12','-keystore',cert,'-alias','loop','-dname','CN=localhost',
    '-ext','SAN=dns:localhost','-validity','1','-keyalg','RSA','-keysize','2048');
  keytool('-exportcert','-keystore',cert,'-alias','loop','-file',cert+'.der');
  keytool('-importcert','-noprompt','-keystore',trust,'-alias','loop','-file',cert+'.der','-storetype','JKS');
  const http = await edge(), mcp = await edge();
  const run = spawn('mvn',['-o','-ntp','-B','-f','examples/self-issued/pom.xml',
    '-Drevetsec.issuerTlsTest=true','-Drevetsec.issuerTlsHttp='+http.port,'-Drevetsec.issuerTlsMcp='+mcp.port,
    '-Djava.net.preferIPv6Addresses=true','-Djdk.net.hosts.file='+hosts,
    '-Djavax.net.ssl.trustStore='+trust,'-Djavax.net.ssl.trustStoreType=JKS',
    '-Dtest=IssuerSocketTests#discoveryLeadsToBoundMachineAndUserCallsOverTheSameCarrier','test'], {stdio:'inherit'});
  const [code] = await once(run,'exit');
  if (code !== 0 || !http.count() || !mcp.count()) throw new Error('Both TLS routes must be exercised');
  console.log('TLS connection counts', {issuer:http.count(), resource:mcp.count()});
} finally {
  for (const socket of sockets) socket.destroy();
  for (const server of edges) server.close();
  rmSync(dir,{recursive:true,force:true});
}

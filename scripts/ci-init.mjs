// Personalise the virtual HEM kept for CI if it is still in its box, then sign
// in once: a wrong passphrase shows here, not in the tests. A personalised
// device is left as it is.
//
//   HEM_URL=... HEM_PASSWORD=... node scripts/ci-init.mjs <path to hem-sdk.js>
//
// For a throwaway device only: the master password is the passphrase with
// " admin" appended, so that whoever knows the one can still administer it.
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const { HEM } = await import(pathToFileURL(resolve(process.argv[2])));
const { HEM_URL: url, HEM_PASSWORD: password } = process.env;
if (!url || !password) throw new Error('HEM_URL and HEM_PASSWORD are needed');

const hem = new HEM(url);
let status = await hem.getStatus();
// No clock after a power-up: init and sign-in need one.
if (!('time' in status)) await hem.hemCheckin();

// "inited" is there only while the device is not personalised.
if ('inited' in status) {
  await hem.initialize(`${password} admin`, password, {
    user: 'hem-ssh-agent CI', email: 'ci@example.com', hostname: new URL(url).hostname, origin: '*',
    trusted_ts: false, trusted_backend: false, allow_keysearch: true,
    // a PPA needs these, an EPA ignores them
    ip: '192.168.7.1/24', storage_mode: 0, storage_disk0size: 8388608, dnsd: false,
    policy: ['raw_ecdh_enabled', 'pubkey_in_search', 'pubkey_in_list'],
  });
  // A PPA formats its disk first and refuses other calls meanwhile.
  for (let i = 0; ; i++) {
    status = await hem.getStatus();
    if (!('inited' in status) && (!status.format || status.format === 'done')) break;
    if (i === 60) throw new Error(`not ready after personalisation: ${JSON.stringify(status)}`);
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.log('personalised');
} else {
  console.log('personalised already');
}

// A client of its own: nothing cached from the personalisation.
await new HEM(url).authorizePassword(password, 'keymgmt:list');
console.log('signed in');

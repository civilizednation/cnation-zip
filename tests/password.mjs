import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {archive} from '../zip-core.mjs';
import {splitArchive,restore} from '../standard-zip.mjs';
import {decryptor,SALT_BYTES,CHECK_BYTES,MAC_BYTES} from '../aes-zip.mjs';
const PW='비밀 암호 #42';
const view=a=>new DataView(a.buffer,a.byteOffset,a.byteLength);
const headOf=async blob=>new Uint8Array(await blob.slice(0,30).arrayBuffer());

// A WinZip AE-2 payload written by pyzipper, an independent implementation: salt, password
// check, ciphertext and authentication code for one STORE entry. Decrypting it pins the key
// derivation, the little-endian AES-CTR counter and the HMAC-SHA1-80 tag against that reference.
const fixture=Uint8Array.from(atob('JWtZvdy8mZJ71wDXvL1+Clw13vJbAW+ue2186DwmiFAhEV46K8SVdnaFPkaq/LTSqk0nrSbv3JHNpRxuZo0h5uT79Y3B8gZN'),c=>c.charCodeAt(0));
{
 const salt=fixture.subarray(0,SALT_BYTES),check=fixture.subarray(SALT_BYTES,SALT_BYTES+CHECK_BYTES);
 const cipher=fixture.subarray(SALT_BYTES+CHECK_BYTES,fixture.length-MAC_BYTES),mac=fixture.subarray(fixture.length-MAC_BYTES);
 const session=await decryptor(PW,salt,check);
 assert.equal(new TextDecoder().decode(session.decrypt(cipher)),'안녕하세요 cnation ZIP 암호 테스트');
 assert.deepEqual(session.mac(),mac);
 await assert.rejects(()=>decryptor('틀린 암호',salt,check),/암호/);
}

const source=[new File([randomBytes(2_500_000)],'random.bin'),
              new File(['한글 문서\n'.repeat(60000)],'문서.txt'),
              new File([''],'빈 파일.txt')];
const paths=['자료/random.bin','자료/문서.txt','자료/빈 파일.txt'];

// No password keeps the archive exactly as before: no encryption flag, no method 99.
const plain=(await archive(source,()=>{},paths)).blob,pv=view(await headOf(plain));
assert.equal(pv.getUint16(6,true)&1,0);assert.notEqual(pv.getUint16(8,true),99);

// A password switches every entry to AE-2: flag bit 0, method 99, CRC 0, 11-byte extra field.
const locked=(await archive(source,()=>{},paths,PW)).blob,lv=view(await headOf(locked));
assert.equal(lv.getUint16(6,true)&1,1);assert.equal(lv.getUint16(8,true),99);
assert.equal(lv.getUint32(14,true),0);assert.equal(lv.getUint16(28,true),11);

const volumes=(await splitArchive(locked,'암호분할','size',1)).map(r=>new File([r.blob],r.name));
assert.ok(volumes.length>1);
const whole=await locked.arrayBuffer();
assert.deepEqual(await (await restore(volumes.toReversed(),()=>{},PW))[0].blob.arrayBuffer(),whole);
assert.deepEqual(await (await restore(volumes.toReversed()))[0].blob.arrayBuffer(),whole); // structure only
await assert.rejects(()=>restore(volumes.toReversed(),()=>{},'틀린 암호'),/암호/);
const bent=new Uint8Array(await volumes[0].arrayBuffer());bent[5000]^=1;
await assert.rejects(()=>restore([new File([bent],volumes[0].name),...volumes.slice(1)],()=>{},PW),/암호|손상/);

console.log('PASS: AE-2 against an independent reference payload, plain archives unchanged, AES-256 headers, encrypted split and byte-exact rejoin with and without the password, wrong password and tampered volume rejected.');

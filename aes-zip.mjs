// WinZip AES (AE-2) for ZIP entries: PBKDF2-HMAC-SHA1 key derivation, AES-256 in CTR mode,
// and an HMAC-SHA1-80 authentication code over the ciphertext.
// AES and HMAC are written out here because WebCrypto cannot serve this format: its AES-CTR
// counts the counter block big-endian while WinZip counts it little-endian, and it has no
// streaming HMAC, which a 512 MB entry needs.
export const SALT_BYTES=16,CHECK_BYTES=2,MAC_BYTES=10,OVERHEAD=SALT_BYTES+CHECK_BYTES+MAC_BYTES;
const ITERATIONS=1000,STRENGTH=3; // 3 = AES-256
const encoder=new TextEncoder();

const S=new Uint8Array(256);
{const rot=(x,s)=>(((x<<s)&255)|(x>>>(8-s)))&255;let p=1,q=1;
 do{p=(p^((p<<1)&255)^((p&0x80)?0x1b:0))&255;                                  // p *= 3
    q=(q^((q<<1)&255))&255;q=(q^((q<<2)&255))&255;q=(q^((q<<4)&255))&255;q=(q^((q&0x80)?0x09:0))&255; // q /= 3
    S[p]=(q^rot(q,1)^rot(q,2)^rot(q,3)^rot(q,4)^0x63)&255;}while(p!==1);
 S[0]=0x63;}
const T0=new Uint32Array(256),T1=new Uint32Array(256),T2=new Uint32Array(256),T3=new Uint32Array(256);
for(let i=0;i<256;i++){const s=S[i],s2=((s<<1)^((s>>7)*0x1b))&255,s3=s2^s;
 T0[i]=((s2<<24)|(s<<16)|(s<<8)|s3)>>>0;T1[i]=(T0[i]>>>8|T0[i]<<24)>>>0;T2[i]=(T0[i]>>>16|T0[i]<<16)>>>0;T3[i]=(T0[i]>>>24|T0[i]<<8)>>>0;}
const sub=t=>((S[t>>>24]<<24)|(S[t>>>16&255]<<16)|(S[t>>>8&255]<<8)|S[t&255])>>>0;

function schedule(key){ // AES-256: 8 key words, 14 rounds, 60 round-key words
 const w=new Uint32Array(60);
 for(let i=0;i<8;i++)w[i]=((key[4*i]<<24)|(key[4*i+1]<<16)|(key[4*i+2]<<8)|key[4*i+3])>>>0;
 let rcon=1;
 for(let i=8;i<60;i++){let t=w[i-1];
  if(i%8===0){t=sub((t<<8|t>>>24)>>>0)^(rcon<<24);rcon=((rcon<<1)^((rcon>>7)*0x1b))&255;}
  else if(i%8===4)t=sub(t);
  w[i]=(w[i-8]^t)>>>0;}
 return w;
}
// One AES block encryption. `out` receives the 16 keystream bytes.
function block(w,a,b,c,d,out){
 a^=w[0];b^=w[1];c^=w[2];d^=w[3];
 for(let r=4;r<56;r+=4){
  const na=(T0[a>>>24]^T1[b>>>16&255]^T2[c>>>8&255]^T3[d&255]^w[r])>>>0,
        nb=(T0[b>>>24]^T1[c>>>16&255]^T2[d>>>8&255]^T3[a&255]^w[r+1])>>>0,
        nc=(T0[c>>>24]^T1[d>>>16&255]^T2[a>>>8&255]^T3[b&255]^w[r+2])>>>0,
        nd=(T0[d>>>24]^T1[a>>>16&255]^T2[b>>>8&255]^T3[c&255]^w[r+3])>>>0;
  a=na;b=nb;c=nc;d=nd;}
 const q0=(sub((a&0xff000000)|(b&0xff0000)|(c&0xff00)|(d&255))^w[56])>>>0,
       q1=(sub((b&0xff000000)|(c&0xff0000)|(d&0xff00)|(a&255))^w[57])>>>0,
       q2=(sub((c&0xff000000)|(d&0xff0000)|(a&0xff00)|(b&255))^w[58])>>>0,
       q3=(sub((d&0xff000000)|(a&0xff0000)|(b&0xff00)|(c&255))^w[59])>>>0;
 out[0]=q0>>>24;out[1]=q0>>>16&255;out[2]=q0>>>8&255;out[3]=q0&255;
 out[4]=q1>>>24;out[5]=q1>>>16&255;out[6]=q1>>>8&255;out[7]=q1&255;
 out[8]=q2>>>24;out[9]=q2>>>16&255;out[10]=q2>>>8&255;out[11]=q2&255;
 out[12]=q3>>>24;out[13]=q3>>>16&255;out[14]=q3>>>8&255;out[15]=q3&255;
}
const swap=x=>(((x&255)<<24)|((x>>>8&255)<<16)|((x>>>16&255)<<8)|(x>>>24&255))>>>0;
// CTR over a counter block holding a little-endian 128-bit count that starts at 1.
function counter(key){
 const w=schedule(key),pad=new Uint8Array(16);let n=1,used=16;
 return bytes=>{const out=new Uint8Array(bytes.length);
  for(let i=0;i<bytes.length;i++){
   if(used===16){block(w,swap(n>>>0),swap(Math.floor(n/4294967296)>>>0),0,0,pad);used=0;n++;}
   out[i]=bytes[i]^pad[used++];}
  return out;};
}

function sha1(){
 const h=Int32Array.of(0x67452301|0,0xefcdab89|0,0x98badcfe|0,0x10325476|0,0xc3d2e1f0|0);
 const buf=new Uint8Array(64),w=new Int32Array(80);let filled=0,total=0;
 const rol=(x,s)=>(x<<s)|(x>>>(32-s));
 function compress(){
  for(let i=0;i<16;i++)w[i]=(buf[4*i]<<24)|(buf[4*i+1]<<16)|(buf[4*i+2]<<8)|buf[4*i+3];
  for(let i=16;i<80;i++)w[i]=rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
  let a=h[0],b=h[1],c=h[2],d=h[3],e=h[4];
  for(let i=0;i<80;i++){
   const f=i<20?((b&c)|(~b&d))+0x5a827999:i<40?(b^c^d)+0x6ed9eba1:i<60?((b&c)|(b&d)|(c&d))-0x70e44324:(b^c^d)-0x359d3e2a;
   const t=(rol(a,5)+f+e+w[i])|0;e=d;d=c;c=rol(b,30);b=a;a=t;}
  h[0]=(h[0]+a)|0;h[1]=(h[1]+b)|0;h[2]=(h[2]+c)|0;h[3]=(h[3]+d)|0;h[4]=(h[4]+e)|0;
 }
 return{
  update(a){total+=a.length;let i=0;
   while(i<a.length){const take=Math.min(64-filled,a.length-i);buf.set(a.subarray(i,i+take),filled);filled+=take;i+=take;
    if(filled===64){compress();filled=0;}}},
  digest(){const bits=total*8;buf[filled++]=0x80;
   if(filled>56){buf.fill(0,filled);compress();filled=0;}
   buf.fill(0,filled);
   const v=new DataView(buf.buffer);v.setUint32(56,Math.floor(bits/4294967296),false);v.setUint32(60,bits>>>0,false);
   compress();
   const out=new Uint8Array(20),o=new DataView(out.buffer);
   for(let i=0;i<5;i++)o.setInt32(4*i,h[i],false);
   return out;}};
}
function hmac(key){ // key is 32 bytes here, always shorter than the 64-byte block
 const pad=new Uint8Array(64);pad.set(key);
 const inner=sha1(),ipad=new Uint8Array(64),opad=new Uint8Array(64);
 for(let i=0;i<64;i++){ipad[i]=pad[i]^0x36;opad[i]=pad[i]^0x5c;}
 inner.update(ipad);
 return{update:a=>inner.update(a),digest(){const outer=sha1();outer.update(opad);outer.update(inner.digest());return outer.digest();}};
}

async function derive(password,salt){
 const base=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
 const bits=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-1',salt,iterations:ITERATIONS},base,(32+32+CHECK_BYTES)*8));
 return{aes:bits.subarray(0,32),mac:bits.subarray(32,64),check:bits.subarray(64)};
}
function session(keys){
 const ctr=counter(keys.aes),tag=hmac(keys.mac);
 return{encrypt(a){const c=ctr(a);tag.update(c);return c;},
        decrypt(a){tag.update(a);return ctr(a);},
        mac(){return tag.digest().subarray(0,MAC_BYTES);}};
}
export async function encryptor(password){
 const salt=crypto.getRandomValues(new Uint8Array(SALT_BYTES)),keys=await derive(password,salt);
 return Object.assign(session(keys),{header:new Uint8Array([...salt,...keys.check])});
}
export async function decryptor(password,salt,check){
 const keys=await derive(password,salt);
 if(keys.check[0]!==check[0]||keys.check[1]!==check[1])throw Error('암호가 올바르지 않습니다. 다시 확인해 주세요.');
 return session(keys);
}
// The 0x9901 extra field that marks an AE-2 entry and carries the real compression method.
export function extraField(method){
 const a=new Uint8Array(11),v=new DataView(a.buffer);
 v.setUint16(0,0x9901,true);v.setUint16(2,7,true);v.setUint16(4,2,true);a[6]=0x41;a[7]=0x45;a[8]=STRENGTH;v.setUint16(9,method,true);
 return a;
}
export function readExtraField(extra){
 for(let at=0;at+4<=extra.length;){const v=new DataView(extra.buffer,extra.byteOffset+at,4),id=v.getUint16(0,true),size=v.getUint16(2,true);
  if(at+4+size>extra.length)return null;
  if(id===0x9901&&size>=7){const f=new DataView(extra.buffer,extra.byteOffset+at+4,size);
   const strength=extra[at+8];if(strength<1||strength>3)return null;
   return{salt:[8,12,16][strength-1],method:f.getUint16(5,true)};}
  at+=4+size;}
 return null;
}

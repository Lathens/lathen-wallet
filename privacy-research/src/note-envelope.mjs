import {createCipheriv,createDecipheriv,createHash,hkdfSync,randomBytes} from 'node:crypto';
import {ml_kem1024} from '@noble/post-quantum/ml-kem.js';

const MAGIC=Buffer.from('LNR1');
const KEM_BYTES=1568, PAYLOAD_BYTES=2048, HEADER_BYTES=4+32+KEM_BYTES+12;
export const ENVELOPE_BYTES=HEADER_BYTES+PAYLOAD_BYTES+16;
export const MAX_NOTE_BYTES=PAYLOAD_BYTES-4;
const DOMAIN=Buffer.from('Lathen/note-envelope/research-v1');

function chainBytes(chainId){
 if(typeof chainId!=='string'||!/^[0-9a-f]{64}$/.test(chainId))throw Error('Expected a lowercase 32-byte chain ID in hex.');
 return Buffer.from(chainId,'hex');
}
function derive(shared,kemCiphertext,chain){
 const salt=createHash('sha3-512').update(kemCiphertext).digest();
 return Buffer.from(hkdfSync('sha512',shared,salt,Buffer.concat([DOMAIN,chain]),32));
}
export function generateNoteKeys(){return ml_kem1024.keygen();}

// This envelope is a research transport object, not a valid ledger transaction.
export function sealNote(noteBytes,recipientPublicKey,chainId){
 if(!(noteBytes instanceof Uint8Array)||noteBytes.length>MAX_NOTE_BYTES)throw Error(`Note payload must contain at most ${MAX_NOTE_BYTES} bytes.`);
 const chain=chainBytes(chainId),{cipherText,sharedSecret}=ml_kem1024.encapsulate(recipientPublicKey);
 const nonce=randomBytes(12),header=Buffer.concat([MAGIC,chain,Buffer.from(cipherText),nonce]);
 const padded=randomBytes(PAYLOAD_BYTES);padded.writeUInt32LE(noteBytes.length);Buffer.from(noteBytes).copy(padded,4);
 const key=derive(sharedSecret,cipherText,chain);
 try{const cipher=createCipheriv('aes-256-gcm',key,nonce);cipher.setAAD(header);return Buffer.concat([header,cipher.update(padded),cipher.final(),cipher.getAuthTag()]);}
 finally{sharedSecret.fill(0);key.fill(0);padded.fill(0);}
}

// Wallets can trial-decrypt fixed-size envelopes; no routing ID is stored here.
// This API makes no constant-time or recipient-key-anonymity guarantee.
export function openNote(envelope,recipientSecretKey,chainId){
 let shared,key,padded;
 try{
  if(!(envelope instanceof Uint8Array)||envelope.length!==ENVELOPE_BYTES)return null;
  const bytes=Buffer.from(envelope),chain=chainBytes(chainId);
  if(!bytes.subarray(0,4).equals(MAGIC)||!bytes.subarray(4,36).equals(chain))return null;
  const kem=bytes.subarray(36,36+KEM_BYTES),nonce=bytes.subarray(36+KEM_BYTES,HEADER_BYTES);
  shared=ml_kem1024.decapsulate(kem,recipientSecretKey);key=derive(shared,kem,chain);
  const decipher=createDecipheriv('aes-256-gcm',key,nonce);decipher.setAAD(bytes.subarray(0,HEADER_BYTES));decipher.setAuthTag(bytes.subarray(-16));
  padded=Buffer.concat([decipher.update(bytes.subarray(HEADER_BYTES,-16)),decipher.final()]);
  const length=padded.readUInt32LE();if(length>MAX_NOTE_BYTES)return null;return Buffer.from(padded.subarray(4,4+length));
 }catch{return null;}finally{shared?.fill(0);key?.fill(0);padded?.fill(0);}
}

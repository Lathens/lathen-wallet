import {ml_dsa87} from '@noble/post-quantum/ml-dsa.js';
const CONTEXT=new TextEncoder().encode('Lathen/block-header/research-v1');
function hex(value,bytes){if(typeof value!=='string'||!new RegExp(`^[0-9a-f]{${bytes*2}}$`).test(value))throw Error('Invalid fixed-length header commitment.');return Buffer.from(value,'hex');}
function encode(header){
 if(typeof header.height!=='bigint'||header.height<0n||header.height>0xffffffffffffffffn)throw Error('Height must be an unsigned u64 bigint.');
 const height=Buffer.alloc(8);height.writeBigUInt64LE(header.height);
 return Buffer.concat([hex(header.chainId,32),height,hex(header.parentCommitment,64),hex(header.blockCommitment,64)]);
}
export function generateValidatorKeys(){return ml_dsa87.keygen();}
export function signHeader(header,secretKey){return ml_dsa87.sign(encode(header),secretKey,{context:CONTEXT});}
export function verifyHeader(header,signature,publicKey){try{return ml_dsa87.verify(signature,encode(header),publicKey,{context:CONTEXT});}catch{return false;}}

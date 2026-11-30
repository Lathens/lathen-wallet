// Lathen BFT v1: the consensus state machine as a PURE, deterministic core.
//
// The BFT core. See
// docs/chain/consensus-implementation.md for the protocol, the safety
// argument sketch.
//
// The core does no I/O, reads no clock and starts no timer. It is driven by
//   begin({ height, set, records })   start (or, with write-ahead-log
//                                      records, resume) one height
//   handle(event)                      one input
// and both return an ORDERED list of effects for the driver to execute:
//   { type: "wal", record }            MUST be durable (fsync) before any
//                                      later effect of the list is executed
//   { type: "broadcast", message }     publish on the consensus topic
//   { type: "timer", height, round, step, ms }
//   { type: "build", height, round }   ask for a block to propose -> "built"
//   { type: "validate", height, blockId, block }  full block validation -> "validated"
//   { type: "commit", height, block, certificate }  decided: apply, then begin(height + 1)
//   { type: "evidence", evidence }     equivocation proof to store and gossip
//   { type: "fetchBlock", height, blockId }  a quorum precommitted a block this node does not hold
//   { type: "ahead", height }          a peer is at a later height (catch-up hint)
//   { type: "alarm", message }
// Events:
//   { type: "message", message }       a decoded consensus message (vote / proposal)
//   { type: "timeout", height, round, step }
//   { type: "work", available }        there is (or is not) something to put in a block
//   { type: "built", height, round, block | null }
//   { type: "validated", height, blockId, valid }
//   { type: "block", height, block }   answer to fetchBlock
//   { type: "resend" }                 re-broadcast this node's own messages of the height
// `core.snapshot()` returns the votes and proposals worth handing to a peer
// that asks (anti-entropy pull); they are fed to its core as ordinary messages.
// After handle({type:"message"}) `core.verdict` is "accept" | "ignore" | "reject".
//
// The algorithm is Tendermint ("The latest gossip on BFT consensus"), with
// the deviations listed in the implementation document: no empty blocks
// (an idle step before round 0), validation as an asynchronous effect,
// commit certificates stored beside the block, voting power.
//
// Signing discipline: at most one proposal, one prevote and one precommit per
// (height, round) is ever signed. Every signed message is emitted as a "wal"
// effect BEFORE its "broadcast" effect; on restart `begin` is given the
// records back and the same messages are re-sent, never different ones.
import {
  makeBinding,
  proposerIndex,
  isQuorum,
  isOneThird,
  isSignedMessageShape,
  signMessage,
  verifyMessage,
  buildCertificate,
  makeEvidence,
  timeoutMs,
  mlDsa87Crypto,
} from "./consensus-types.mjs";

const HEX32 = /^[0-9a-f]{64}$/;
export const CORE_LIMITS = Object.freeze({
  maxRoundsPerValidator: 64, // distinct rounds one validator's votes are kept for, per height
  maxBlocks: 8, // proposal bodies held per height
  maxBufferedMessages: 256, // messages for height + 1 kept until the height starts
  maxBufferedProposals: 2,
  resendRounds: 16,
});

export class ConsensusCore {
  /**
   * @param options.signer  { consensusKey (base64 public key), secretKey } or null (observer)
   */
  constructor({ chainId, genesisHash, params, signer = null, crypto = mlDsa87Crypto, limits = {} }) {
    this.chainId = chainId;
    this.genesisHash = genesisHash;
    this.params = params;
    this.signer = signer;
    this.crypto = crypto;
    this.limits = { ...CORE_LIMITS, ...limits };
    this.height = 0;
    this.future = [];
    this.work = false;
    this.verdict = "ignore";
  }

  // -------------------------------------------------------------------------
  // Height start / restart
  // -------------------------------------------------------------------------
  begin({ height, set, records = [], canSign = true, work = this.work }) {
    this.height = height;
    this.work = work === true;
    this.building = false;
    this.set = set;
    this.binding = makeBinding(this.chainId, this.genesisHash, set);
    // `canSign: false` (the signing state cannot vouch for this height): observe only.
    this.index =
      this.signer && canSign ? set.validators.findIndex((v) => v.consensusKey === this.signer.consensusKey) : -1;
    this.round = -1;
    this.step = "idle";
    this.lockedRound = -1;
    this.lockedBlockId = null;
    this.validRound = -1;
    this.validBlockId = null;
    this.proposals = new Map(); // round -> signed proposal (no block)
    this.blocks = new Map(); // blockId -> { block, status: "pending" | "valid" | "invalid", round }
    // round -> Map(index -> Map(blockId | "nil" -> vote)). A validator that
    // equivocates has several entries: each of its votes counts towards the
    // value it names (this is the power the safety argument already grants a
    // Byzantine validator, and without it an honest validator locked on a
    // block could never prove its lock to the others).
    this.votes = { prevote: new Map(), precommit: new Map() };
    this.roundsOf = new Map(); // index -> Set(rounds with a stored vote)
    this.highest = new Map(); // index -> highest round seen in a verified message
    this.signed = new Map(); // "type:round" -> { message, block }
    this.timers = new Set();
    this.evidenced = new Set();
    this.requested = new Set();
    this.alarmed = new Set();
    const fx = [];
    // ---- resume from the write-ahead log -----------------------------------
    let top = -1;
    for (const record of records) {
      if (record?.t !== "signed" || record.height !== height) continue;
      const message = record.message;
      if (this.index < 0 || message.validator !== this.index)
        throw Error("Write-ahead log belongs to a different validator");
      const key = `${message.type}:${message.round}`;
      if (this.signed.has(key)) throw Error("Write-ahead log holds two messages for one step");
      this.signed.set(key, { message, block: record.block ?? null });
      top = Math.max(top, message.round);
      if (record.block) this.#holdBlock(message.blockId, record.block, message.round, fx);
      if (message.type === "proposal") this.proposals.set(message.round, message);
      else this.#store(message);
      if (message.type === "precommit" && message.blockId !== null && message.round > this.lockedRound) {
        this.lockedRound = this.validRound = message.round;
        this.lockedBlockId = this.validBlockId = message.blockId;
      }
    }
    if (top >= 0) {
      this.round = top;
      this.step = this.signed.has(`precommit:${top}`) ? "precommit" : this.signed.has(`prevote:${top}`) ? "prevote" : "propose";
      this.#timer(this.step, top, fx);
      this.#resend(fx);
    }
    const buffered = this.future;
    this.future = [];
    for (const message of buffered) this.#message(message, fx);
    this.#evaluate(fx);
    return fx;
  }

  handle(event) {
    const fx = [];
    this.verdict = "ignore";
    if (this.height === 0) return fx;
    switch (event?.type) {
      case "message":
        this.verdict = this.#message(event.message, fx);
        break;
      case "timeout":
        this.#timeout(event, fx);
        break;
      case "work":
        this.work = event.available === true;
        // A proposer that had nothing to propose when its round started builds
        // as soon as there is something, instead of wasting the round.
        if (this.work && this.step === "propose") this.#maybeBuild(fx);
        break;
      case "built":
        this.#built(event, fx);
        break;
      case "validated": {
        const entry = this.blocks.get(event.blockId);
        if (event.height === this.height && entry && entry.status === "pending")
          entry.status = event.valid === true ? "valid" : "invalid";
        break;
      }
      case "block": {
        const block = event.block;
        if (
          event.height === this.height &&
          block &&
          typeof block === "object" &&
          block.height === this.height &&
          typeof block.commitment === "string" &&
          this.requested.has(block.commitment) &&
          !this.blocks.has(block.commitment)
        )
          this.blocks.set(block.commitment, { block, status: "pending", round: -1 });
        break;
      }
      case "resend":
        this.#resend(fx);
        return fx;
      default:
        return fx;
    }
    this.#evaluate(fx);
    return fx;
  }

  // -------------------------------------------------------------------------
  // Tallies
  // -------------------------------------------------------------------------
  /** Voting power behind `match` (a block id or null for nil); behind anything when `match` is undefined. */
  #power(type, round, match) {
    let power = 0;
    const key = match ?? "nil";
    for (const [index, values] of this.votes[type].get(round) ?? [])
      if (match === undefined || values.has(key)) power += this.set.validators[index].power;
    return power;
  }
  #quorum(type, round, match) {
    return isQuorum(this.#power(type, round, match), this.set.totalPower);
  }
  #store(vote) {
    let byRound = this.votes[vote.type].get(vote.round);
    if (!byRound) this.votes[vote.type].set(vote.round, (byRound = new Map()));
    let values = byRound.get(vote.validator);
    if (!values) byRound.set(vote.validator, (values = new Map()));
    values.set(vote.blockId ?? "nil", vote);
    let rounds = this.roundsOf.get(vote.validator);
    if (!rounds) this.roundsOf.set(vote.validator, (rounds = new Set()));
    rounds.add(vote.round);
    this.#seen(vote.validator, vote.round);
  }
  #seen(index, round) {
    if ((this.highest.get(index) ?? -1) < round) this.highest.set(index, round);
  }
  /** Bounded storage: at most maxRoundsPerValidator rounds per validator; the oldest round below the current one goes first. */
  #room(index, round) {
    const rounds = this.roundsOf.get(index);
    if (!rounds || rounds.has(round) || rounds.size < this.limits.maxRoundsPerValidator) return true;
    let oldest = Infinity;
    for (const r of rounds) if (r < oldest) oldest = r;
    if (!(oldest < this.round) || oldest === this.lockedRound || oldest === this.validRound) return false;
    rounds.delete(oldest);
    this.votes.prevote.get(oldest)?.delete(index);
    this.votes.precommit.get(oldest)?.delete(index);
    return true;
  }
  #holdBlock(blockId, block, round, fx) {
    if (this.blocks.has(blockId)) return true;
    if (this.blocks.size >= this.limits.maxBlocks) {
      for (const [id, entry] of this.blocks)
        if (entry.round < this.round && id !== this.lockedBlockId && id !== this.validBlockId) {
          this.blocks.delete(id);
          break;
        }
      if (this.blocks.size >= this.limits.maxBlocks) return false;
    }
    this.blocks.set(blockId, { block, status: "pending", round });
    fx.push({ type: "validate", height: this.height, blockId, block });
    return true;
  }

  // -------------------------------------------------------------------------
  // Messages
  // -------------------------------------------------------------------------
  #message(raw, fx) {
    if (!raw || typeof raw !== "object" || (raw.k !== "vote" && raw.k !== "proposal")) return "reject";
    // `seq` only makes a re-sent message distinct for the gossip layer's duplicate filter.
    const { k, block, seq, ...signed } = raw;
    if ((k === "proposal") !== (signed.type === "proposal")) return "reject";
    if (!Number.isSafeInteger(signed.height) || signed.height < 1) return "reject";
    if (signed.height < this.height) return "ignore";
    if (signed.height > this.height) {
      fx.push({ type: "ahead", height: signed.height });
      if (signed.height === this.height + 1 && this.future.length < this.limits.maxBufferedMessages) {
        if (k !== "proposal" || this.future.filter((m) => m.k === "proposal").length < this.limits.maxBufferedProposals)
          this.future.push(raw);
      }
      return "ignore";
    }
    if (!isSignedMessageShape(signed, this.set.validators.length)) return "reject";
    if (k === "proposal") return this.#proposal(signed, block, fx);
    if (block !== undefined) return "reject";
    const held = this.votes[signed.type].get(signed.round)?.get(signed.validator);
    if (held?.has(signed.blockId ?? "nil")) return "ignore";
    if (held) {
      // A second, different vote of one validator for one step: equivocation.
      // It is kept (bounded: nil, or a block this node holds) and counted.
      if (signed.blockId !== null && !this.blocks.has(signed.blockId)) return "ignore";
      if (!verifyMessage(this.crypto, this.binding, this.set, signed)) return "reject";
      this.#evidence(held.values().next().value, signed, fx);
      this.#store(signed);
      return "accept";
    }
    if (!this.#room(signed.validator, signed.round)) return "ignore";
    if (!verifyMessage(this.crypto, this.binding, this.set, signed)) return "reject";
    this.#store(signed);
    return "accept";
  }
  #evidence(held, signed, fx) {
    const key = `${signed.type}:${signed.round}:${signed.validator}`;
    if (this.evidenced.has(key)) return;
    this.evidenced.add(key);
    fx.push({ type: "evidence", evidence: makeEvidence(held, signed) });
  }
  #conflict(held, signed, fx) {
    const key = `${signed.type}:${signed.round}:${signed.validator}`;
    if (this.evidenced.has(key)) return "ignore";
    if (!verifyMessage(this.crypto, this.binding, this.set, signed)) return "reject";
    this.#evidence(held, signed, fx);
    return "accept";
  }
  #proposal(signed, block, fx) {
    if (signed.validator !== proposerIndex(this.set, this.height, signed.round)) return "reject";
    const held = this.proposals.get(signed.round);
    if (held) {
      if (held.blockId === signed.blockId && held.validRound === signed.validRound) return "ignore";
      return this.#conflict(held, signed, fx);
    }
    if (
      !block ||
      typeof block !== "object" ||
      Array.isArray(block) ||
      block.commitment !== signed.blockId ||
      block.height !== this.height
    )
      return "reject";
    if (!verifyMessage(this.crypto, this.binding, this.set, signed)) return "reject";
    this.#seen(signed.validator, signed.round);
    if (!this.#holdBlock(signed.blockId, block, signed.round, fx)) return "ignore";
    this.proposals.set(signed.round, signed);
    return "accept";
  }

  // -------------------------------------------------------------------------
  // Signing (the only place a signature is produced)
  // -------------------------------------------------------------------------
  #sign(type, round, blockId, validRound, block, fx) {
    if (this.index < 0) return null;
    const key = `${type}:${round}`,
      previous = this.signed.get(key);
    if (previous) {
      const m = previous.message;
      if (m.blockId !== blockId || (type === "proposal" && m.validRound !== validRound)) {
        // Never sign a second, different message for one step.
        this.#alarm(`refused to sign a conflicting ${type} at height ${this.height} round ${round}`, fx);
        return null;
      }
      return m;
    }
    const message = signMessage(this.crypto, this.binding, this.signer.secretKey, {
      type,
      height: this.height,
      round,
      blockId,
      validRound,
      validator: this.index,
    });
    this.signed.set(key, { message, block });
    fx.push({ type: "wal", record: { t: "signed", height: this.height, message, ...(block ? { block } : {}) } });
    fx.push({ type: "broadcast", message: this.#wire(message, block) });
    return message;
  }
  #wire(message, block) {
    return message.type === "proposal" ? { k: "proposal", ...message, block } : { k: "vote", ...message };
  }
  #alarm(message, fx) {
    if (this.alarmed.has(message)) return;
    this.alarmed.add(message);
    fx.push({ type: "alarm", message });
  }
  #timer(step, round, fx) {
    const key = `${step}:${round}`;
    if (this.timers.has(key)) return;
    this.timers.add(key);
    fx.push({ type: "timer", height: this.height, round, step, ms: timeoutMs(this.params, step, round) });
  }
  #resend(fx) {
    let proposal = null;
    for (const { message, block } of this.signed.values()) {
      if (message.type === "proposal") {
        if (!proposal || proposal.message.round < message.round) proposal = { message, block };
      } else if (message.round > this.round - this.limits.resendRounds)
        fx.push({ type: "broadcast", message: this.#wire(message) });
    }
    if (proposal && proposal.message.round === this.round)
      fx.push({ type: "broadcast", message: this.#wire(proposal.message, proposal.block) });
  }

  // -------------------------------------------------------------------------
  // Round changes, proposing, voting
  // -------------------------------------------------------------------------
  #startRound(round, fx) {
    this.round = round;
    this.step = "propose";
    this.#timer("propose", round, fx);
    this.building = false;
    if (this.index !== proposerIndex(this.set, this.height, round)) return;
    if (this.signed.has(`proposal:${round}`)) return;
    if (this.validBlockId !== null) {
      const entry = this.blocks.get(this.validBlockId);
      if (entry) this.#propose(round, entry.block, this.validRound, fx);
    } else this.#maybeBuild(fx);
  }
  #maybeBuild(fx) {
    if (
      this.building ||
      this.validBlockId !== null ||
      this.index < 0 ||
      this.index !== proposerIndex(this.set, this.height, this.round) ||
      this.signed.has(`proposal:${this.round}`)
    )
      return;
    this.building = true;
    fx.push({ type: "build", height: this.height, round: this.round });
  }
  #propose(round, block, validRound, fx) {
    const message = this.#sign("proposal", round, block.commitment, validRound, block, fx);
    if (message) this.proposals.set(round, message);
  }
  #built(event, fx) {
    const block = event.block;
    if (event.height === this.height && event.round === this.round) this.building = false;
    if (
      event.height !== this.height ||
      event.round !== this.round ||
      this.step !== "propose" ||
      this.validBlockId !== null ||
      this.index !== proposerIndex(this.set, this.height, this.round) ||
      this.signed.has(`proposal:${this.round}`) ||
      !block ||
      typeof block !== "object" ||
      block.height !== this.height ||
      typeof block.commitment !== "string" ||
      !HEX32.test(block.commitment)
    )
      return;
    // A block this node built went through the full ledger rules while it was built.
    const entry = this.blocks.get(block.commitment);
    if (entry) entry.status = "valid";
    else this.blocks.set(block.commitment, { block, status: "valid", round: this.round });
    this.#propose(this.round, block, -1, fx);
  }
  #vote(type, blockId, fx) {
    const block = type === "precommit" && blockId !== null ? this.blocks.get(blockId)?.block ?? null : null;
    const message = this.#sign(type, this.round, blockId, -1, block, fx);
    if (message) this.#store(message);
    this.step = type;
  }
  #timeout({ height, round, step }, fx) {
    if (height !== this.height || round !== this.round || this.step === "decided") return;
    if (step === "propose" && this.step === "propose") this.#vote("prevote", null, fx);
    else if (step === "prevote" && this.step === "prevote") this.#vote("precommit", null, fx);
    else if (step === "precommit") this.#startRound(round + 1, fx);
  }

  #evaluate(fx) {
    for (let guard = 0; guard < 10_000 && this.#advance(fx); guard++);
  }
  /** Applies the first enabled rule; returns true when the state changed. */
  #advance(fx) {
    if (this.step === "decided") return false;
    const total = this.set.totalPower;
    // ---- decide: a quorum of precommits for one block in ANY round ----------
    for (const [round, byIndex] of this.votes.precommit) {
      const ids = new Set();
      for (const values of byIndex.values()) for (const key of values.keys()) if (key !== "nil") ids.add(key);
      for (const id of ids) {
        if (!this.#quorum("precommit", round, id)) continue;
        const entry = this.blocks.get(id);
        if (!entry) {
          if (!this.requested.has(id)) {
            this.requested.add(id);
            fx.push({ type: "fetchBlock", height: this.height, blockId: id });
          }
          continue;
        }
        // The decision does not depend on this node's own verdict: the ledger
        // validates the block again when it commits and REFUSES an invalid
        // one (the driver then raises an alarm and the node stays here).
        if (entry.status === "invalid")
          this.#alarm(`a quorum precommitted block ${id} at height ${this.height}, which this node found invalid`, fx);
        this.step = "decided";
        const precommits = [...byIndex.values()].map((values) => values.get(id)).filter(Boolean);
        fx.push({
          type: "commit",
          height: this.height,
          block: entry.block,
          certificate: buildCertificate(this.binding, this.height, round, id, precommits),
        });
        return false;
      }
    }
    // ---- round skip: more than 1/3 of the power is in a later round --------
    const later = [...new Set(this.highest.values())].filter((r) => r > this.round).sort((a, b) => b - a);
    for (const target of later) {
      let power = 0;
      for (const [index, round] of this.highest) if (round >= target) power += this.set.validators[index].power;
      if (isOneThird(power, total)) {
        this.#startRound(target, fx);
        return true;
      }
    }
    // ---- idle: no empty blocks ----------------------------------------------
    if (this.step === "idle") {
      const first = this.proposals.get(0);
      if (this.work || (first && this.blocks.get(first.blockId)?.status === "valid")) {
        this.#startRound(0, fx);
        return true;
      }
      return false;
    }
    const round = this.round,
      proposal = this.proposals.get(round),
      entry = proposal ? this.blocks.get(proposal.blockId) : null,
      id = proposal?.blockId;
    if (this.step === "propose" && entry && entry.status !== "pending") {
      if (entry.status === "invalid") {
        this.#vote("prevote", null, fx);
        return true;
      }
      if (proposal.validRound === -1) {
        this.#vote("prevote", this.lockedRound === -1 || this.lockedBlockId === id ? id : null, fx);
        return true;
      }
      if (this.#quorum("prevote", proposal.validRound, id)) {
        this.#vote("prevote", this.lockedRound <= proposal.validRound || this.lockedBlockId === id ? id : null, fx);
        return true;
      }
    }
    const polka = entry?.status === "valid" && this.#quorum("prevote", round, id);
    if (this.step === "prevote") {
      if (isQuorum(this.#power("prevote", round), total)) this.#timer("prevote", round, fx);
      if (polka) {
        this.lockedRound = this.validRound = round;
        this.lockedBlockId = this.validBlockId = id;
        this.#vote("precommit", id, fx);
        return true;
      }
      if (this.#quorum("prevote", round, null)) {
        this.#vote("precommit", null, fx);
        return true;
      }
    }
    if (this.step === "precommit" && polka && this.validRound !== round) {
      this.validRound = round;
      this.validBlockId = id;
      return true;
    }
    if (isQuorum(this.#power("precommit", round), total)) this.#timer("precommit", round, fx);
    return false;
  }

  /** Read-only summary (for status endpoints and tests). */
  status() {
    return {
      height: this.height,
      round: this.round,
      step: this.step,
      validator: this.index,
      lockedRound: this.lockedRound,
      lockedBlockId: this.lockedBlockId,
      validRound: this.validRound,
    };
  }
  /**
   * What a peer at this height may be missing: every vote held for the
   * current and previous round and for the locked / valid rounds, and the
   * signed proposals (without blocks) of those rounds. Bounded by
   * 4 rounds x validators x (maxBlocks + 1) values x 2 types.
   */
  snapshot() {
    if (this.height === 0) return null;
    const rounds = new Set([this.round, this.round - 1, this.lockedRound, this.validRound].filter((r) => r >= 0)),
      votes = [],
      proposals = [];
    for (const round of rounds) {
      for (const type of ["prevote", "precommit"])
        for (const values of this.votes[type].get(round)?.values() ?? []) votes.push(...values.values());
      if (this.proposals.has(round)) proposals.push(this.proposals.get(round));
    }
    return { height: this.height, votes, proposals };
  }
  hasProposal(round) {
    return this.proposals.has(round);
  }
  /** The block held for `blockId` at the current height, or null (to answer a peer's fetch). */
  blockOf(blockId) {
    return this.blocks.get(blockId)?.block ?? null;
  }
}

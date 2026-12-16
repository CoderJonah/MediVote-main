import pytest

from medivote.chain.commit import (
    PRECOMMIT,
    PREVOTE,
    SIG_TAG_VOTE,
    Commit,
    CommitSig,
    verify_commit,
    vote_sign_bytes,
)
from medivote.chain.validators import Validator, ValidatorSet
from medivote.crypto.sigs import SigningKey, verify
from medivote.errors import ChainError, CryptoError

CHAIN = "test-chain"


def test_sign_verify_and_domain_separation():
    key = SigningKey.generate()
    sig = key.sign("a", b"msg")
    assert verify(key.public_key, "a", b"msg", sig)
    assert not verify(key.public_key, "b", b"msg", sig)
    assert not verify(key.public_key, "a", b"msg2", sig)
    assert not verify(SigningKey.generate().public_key, "a", b"msg", sig)
    assert not verify(key.public_key, "a", b"msg", sig[:-1] + bytes([sig[-1] ^ 1]))
    assert not verify(key.public_key[:-1], "a", b"msg", sig)
    assert not verify(key.public_key, "a", b"msg", sig[:-1])
    assert SigningKey(key.seed).public_key == key.public_key
    assert key.seed.hex() not in repr(key)
    with pytest.raises(CryptoError):
        SigningKey(b"short")
    with pytest.raises(CryptoError):
        key.sign("", b"m")


def _set(n, powers=None):
    keys = [SigningKey.generate() for _ in range(n)]
    vals = [Validator(k.public_key, (powers or [1] * n)[i], f"v{i}") for i, k in enumerate(keys)]
    return keys, ValidatorSet(vals)


@pytest.mark.parametrize("n,quorum,faulty", [(1, 1, 0), (2, 2, 0), (3, 3, 0), (4, 3, 1), (7, 5, 2), (10, 7, 3)])
def test_quorum_arithmetic(n, quorum, faulty):
    _, vs = _set(n)
    assert vs.quorum_power == quorum and vs.max_faulty_power == faulty
    assert 2 * vs.quorum_power - vs.total_power > vs.max_faulty_power  # quorums intersect in an honest validator


def test_validator_set_rules():
    keys, vs = _set(4, [1, 2, 3, 4])
    assert vs.total_power == 10 and len(vs) == 4
    assert [v.public_key for v in vs.validators] == sorted(k.public_key for k in keys)
    assert vs.power_of(b"x" * 32) == 0 and b"x" * 32 not in vs
    pk = keys[0].public_key
    assert vs.power_of_signers([pk, pk, pk]) == vs.power_of(pk)  # duplicates count once
    assert ValidatorSet.from_obj(vs.to_obj()) == vs and ValidatorSet.from_obj(vs.to_obj()).digest() == vs.digest()
    assert {vs.proposer(h, 0) for h in range(4)} == {k.public_key for k in keys}
    assert vs.proposer(5, 2) == vs.proposer(7, 0)
    for bad in ([], [Validator(pk, 0)], [Validator(pk), Validator(pk)], [Validator(b"short")], [Validator(pk, True)]):
        with pytest.raises(ChainError):
            ValidatorSet(bad)


def _commit(keys, vs, height=5, round_=0, block_hash=b"\x11" * 32, signers=None):
    msg = vote_sign_bytes(CHAIN, height, round_, PRECOMMIT, block_hash)
    chosen = sorted(signers if signers is not None else keys, key=lambda k: k.public_key)
    return Commit(height, round_, block_hash, tuple(CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, msg)) for k in chosen))


def test_commit_verification():
    keys, vs = _set(4)
    good = _commit(keys, vs)
    assert verify_commit(good, vs, CHAIN)
    assert verify_commit(_commit(keys, vs, signers=keys[:3]), vs, CHAIN)
    assert not verify_commit(_commit(keys, vs, signers=keys[:2]), vs, CHAIN)  # below quorum
    assert not verify_commit(good, vs, "other-chain")
    assert Commit.from_obj(good.to_obj()) == good
    # tampering
    assert not verify_commit(Commit(6, 0, good.block_hash, good.signatures), vs, CHAIN)
    assert not verify_commit(Commit(5, 1, good.block_hash, good.signatures), vs, CHAIN)
    assert not verify_commit(Commit(5, 0, b"\x22" * 32, good.signatures), vs, CHAIN)
    assert not verify_commit(Commit(5, 0, good.block_hash, ()), vs, CHAIN)
    # duplicate signer cannot fake a quorum
    one = good.signatures[0]
    assert not verify_commit(Commit(5, 0, good.block_hash, (one, one, one)), vs, CHAIN)
    # unsorted signatures are rejected (one canonical form)
    assert not verify_commit(Commit(5, 0, good.block_hash, tuple(reversed(good.signatures))), vs, CHAIN)
    # outsider signature invalidates the commit
    outsider = SigningKey.generate()
    msg = vote_sign_bytes(CHAIN, 5, 0, PRECOMMIT, good.block_hash)
    extra = tuple(sorted(good.signatures + (CommitSig(outsider.public_key, outsider.sign(SIG_TAG_VOTE, msg)),), key=lambda s: s.validator))
    assert not verify_commit(Commit(5, 0, good.block_hash, extra), vs, CHAIN)
    # prevotes are not precommits
    pv = vote_sign_bytes(CHAIN, 5, 0, PREVOTE, good.block_hash)
    fake = tuple(CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, pv)) for k in sorted(keys, key=lambda k: k.public_key))
    assert not verify_commit(Commit(5, 0, good.block_hash, fake), vs, CHAIN)


def test_commit_decoding_is_strict():
    keys, vs = _set(4)
    obj = _commit(keys, vs).to_obj()
    for mutate in (lambda o: o.pop("round"), lambda o: o.update(height=-1), lambda o: o.update(height=True),
                   lambda o: o.update(block_hash="00"), lambda o: o.update(signatures="x"),
                   lambda o: o["signatures"][0].update(validator="zz")):
        bad = {**obj, "signatures": [dict(s) for s in obj["signatures"]]}
        mutate(bad)
        with pytest.raises(ChainError):
            Commit.from_obj(bad)
    with pytest.raises(ChainError):
        vote_sign_bytes(CHAIN, 1, 0, "other", None)

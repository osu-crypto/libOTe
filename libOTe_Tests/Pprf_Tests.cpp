#include "Pprf_Tests.h"

#include "libOTe/Tools/Pprf/RegularPprf.h"
#include "libOTe/Tools/Pprf/HalfTreePprf.h"
#include "libOTe/Tools/Pprf/StationaryPprf.h"
#include "cryptoTools/Common/TestCollection.h"

#ifdef ENABLE_PPRF
#include "cryptoTools/Common/Log.h"
#include "Common.h"
#include <numeric>
using namespace osuCrypto;
using namespace tests_libOTe;


template<typename F, typename G, typename Ctx>
void RegularPprf_expandOne_test_impl(u64 domain, bool program)
{
	const u64 pntCount = 8;
	PRNG prng(CCBlock);
	Ctx ctx;
	RegularPprfSender<F, Ctx> sender;
	RegularPprfReceiver<F, Ctx> receiver;
	sender.configure(domain, pntCount);
	receiver.configure(domain, pntCount);

	auto sendOts = std::vector<std::array<block, 2>>(sender.baseOtCount());
	auto recvOts = std::vector<block>(sender.baseOtCount());
	auto choices = receiver.sampleChoiceBits(prng);
	prng.get(sendOts.data(), sendOts.size());
	for (u64 i = 0; i < sendOts.size(); ++i)
		recvOts[i] = sendOts[i][choices[i]];
	sender.setBase(sendOts);
	receiver.setBase(recvOts);

	auto values = ctx.template makeVec<F>(pntCount);
	for (auto& value : values)
		ctx.fromBlock(value, prng.get<block>());
	auto senderOutput = ctx.template makeVec<F>(pntCount * domain);
	auto receiverOutput = ctx.template makeVec<F>(pntCount * domain);
	auto points = receiver.getPoints(PprfOutputFormat::ByTreeIndex);
	auto sockets = coproto::LocalAsyncSocket::makePair();
	auto send = sender.expand(
		sockets[0], values, prng.get(), senderOutput,
		PprfOutputFormat::ByTreeIndex, program, 1, ctx);
	auto recv = receiver.expand(
		sockets[1], receiverOutput,
		PprfOutputFormat::ByTreeIndex, program, 1, ctx);
	macoro::sync_wait(macoro::when_all_ready(std::move(send), std::move(recv)));

	for (u64 tree = 0; tree < pntCount; ++tree)
	{
		for (u64 leaf = 0; leaf < domain; ++leaf)
		{
			const auto index = tree * domain + leaf;
			auto expected = ctx.template makeVec<F>(1);
			if (leaf == points[tree])
			{
				if (program)
					ctx.plus(expected[0], senderOutput[index], values[tree]);
				else
					ctx.zero(expected.begin(), expected.end());
			}
			else
				ctx.copy(expected[0], senderOutput[index]);
			if (!ctx.eq(expected[0], receiverOutput[index]))
				throw RTE_LOC;
		}
	}
}

#ifdef OC_ENABLE_VAES
static void checkRegularInternalLevel(const AES& aes, const auto& key)
{
	using Row = AlignedArray<block, 8>;
	PRNG prng(CCBlock);
	for (u64 width : { 0, 1, 2, 3, 4, 8, 17 })
	{
		std::vector<Row> parents(width), children(2 * width);
		Row left, right;
		prng.get(left.data(), left.size());
		prng.get(right.data(), right.size());
		Row expectedLeft = left, expectedRight = right;
		const block initialLeft = pprfVaes::fold8(left.data());
		const block initialRight = pprfVaes::fold8(right.data());
		for (auto& row : parents)
			prng.get(row.data(), row.size());
		pprfVaes::internalLevel(key, parents.data(), children.data(), width, left.data(), right.data());
		for (u64 p = 0; p < width; ++p)
			for (u64 lane = 0; lane < 8; ++lane)
			{
				const auto parent = parents[p][lane];
				const auto encrypted = aes.ecbEncBlock(parent);
				const auto l = AES::roundEnc(encrypted, parent);
				const auto r = encrypted.add_epi64(parent);
				if (children[2 * p][lane] != l || children[2 * p + 1][lane] != r)
					throw UnitTestFail("regular PPRF internal child mismatch");
				expectedLeft[lane] ^= l;
				expectedRight[lane] ^= r;
			}
		block leftSum = ZeroBlock, rightSum = ZeroBlock;
		for (u64 lane = 0; lane < 8; ++lane)
		{
			leftSum ^= expectedLeft[lane];
			rightSum ^= expectedRight[lane];
		}
		if (left != expectedLeft || right != expectedRight ||
			pprfVaes::fold8(left.data()) != leftSum || pprfVaes::fold8(right.data()) != rightSum)
			throw UnitTestFail("regular PPRF internal correction mismatch");
		if constexpr (std::is_same_v<std::remove_cvref_t<decltype(key)>, pprfVaes::Key>)
		{
			std::vector<Row> actual(children.size());
			const auto sums = pprfVaes::internalLevelSums(key, parents.data(), actual.data(), width);
			if (actual != children || sums[0] != (initialLeft ^ leftSum) || sums[1] != (initialRight ^ rightSum))
				throw UnitTestFail("regular PPRF reduced level mismatch");
		}
	}
}

template<typename Key>
static void checkRegularLeafLevel()
{
	using Row = AlignedArray<block, 8>;
	PRNG prng(CCBlock);
	const Key k0(gGgmAes[0]), k1(gGgmAes[1]);
	for (u64 width : { 0, 1, 2, 3, 8 })
	{
		std::vector<Row> parents(width);
		for (auto& row : parents)
			prng.get(row.data(), row.size());
		// Offset the destination by one block and guard both ends.
		std::vector<block> leaves(16 * width + 2, AllOneBlock);
		auto expected = leaves;
		std::array<Row, 2> sums;
		for (auto& row : sums)
			prng.get(row.data(), row.size());
		auto expectedSums = sums;
		for (u64 p = 0; p < width; ++p)
			for (u64 side = 0; side < 2; ++side)
				for (u64 lane = 0; lane < 8; ++lane)
				{
					const auto parent = parents[p][lane];
					const auto leaf = gGgmAes[side].ecbEncBlock(parent) ^ parent;
					expected[1 + 16 * p + 8 * side + lane] = leaf;
					expectedSums[side][lane] ^= leaf;
				}

		pprfVaes::leafLevel(k0, k1, parents.data(), leaves.data() + 1, width,
			sums[0].data(), sums[1].data());
		if (leaves != expected || sums != expectedSums)
			throw UnitTestFail("regular PPRF leaf or correction mismatch");
	}
}
#endif

void RegularPprf_expandOne_test(const oc::CLP& cmd)
{
#if defined(ENABLE_SILENTOT) || defined(ENABLE_SILENT_VOLE)

#ifdef OC_ENABLE_VAES
	checkRegularInternalLevel(mAesFixedKey, pprfVaes::YmmKey(mAesFixedKey));
	checkRegularLeafLevel<pprfVaes::YmmKey>();
#ifdef ENABLE_AVX512
	checkRegularInternalLevel(mAesFixedKey, pprfVaes::ZmmKey(mAesFixedKey));
	checkRegularLeafLevel<pprfVaes::ZmmKey>();
#endif
#endif

	// Check both serialized choices, including the one the receiver never opens.
	// The expected masks come from the PRNG stream the leaf OTs have always used,
	// so the direct-AES fast paths stay wire-compatible with older peers.
	PRNG prng(CCBlock);
	for (const u64 bytes : { 16, 32 })
	{
		for (const u64 offset : { 0, 1, 15 })
		{
			std::array<block, 2> keys;
			prng.get(keys.data(), keys.size());
			std::array<u8, 80> actual;
			prng.get(actual.data(), actual.size());
			auto expected = actual;
			for (u64 choice = 0; choice < 2; ++choice)
			{
				PRNG stream(keys[1 ^ choice], divCeil(bytes, sizeof(block)));
				for (u64 i = 0; i < bytes; ++i)
					expected[offset + choice * bytes + i] ^= stream.get<u8>();
			}
			auto single = actual;
			PRNG masker;
			for (u64 choice = 0; choice < 2; ++choice)
				pprf::xorLeafMask({ single.data() + offset + choice * bytes, bytes }, keys[1 ^ choice], masker);
			pprf::xorSenderLeafMasks({ actual.data() + offset, 2 * bytes }, bytes, keys);
			if (actual != expected || single != expected)
				throw RTE_LOC;
		}
	}

	for (u64 domain : { 2, 128, 4522}) for (bool program : {true, false})
	{

		RegularPprf_expandOne_test_impl<u64, u64, CoeffCtxInteger>(domain, program);
		RegularPprf_expandOne_test_impl<block, block, CoeffCtxGF128>(domain, program);
		RegularPprf_expandOne_test_impl<std::array<u32, 11>, u32, CoeffCtxArray<u32, 11>>(domain, program);

	}

#else
	throw UnitTestSkipped("ENABLE_SILENTOT not defined.");
#endif
}

void Pprf_Audit_Test(const oc::CLP&)
{
#if defined(ENABLE_SILENTOT) || defined(ENABLE_SILENT_VOLE)
	auto expectThrow = [](auto&& fn, const char* message) {
		bool rejected = false;
		try { fn(); }
		catch (const std::exception&) { rejected = true; }
		if (!rejected)
			throw UnitTestFail(message);
	};

	// Configuration must reject dimensions that make later products or
	// shifts invalid.
	{
		RegularPprfSender<block> sender;
		RegularPprfReceiver<block> receiver;
		expectThrow([&] { sender.configure(4, 0); },
			"PPRF sender accepted zero points");
		expectThrow([&] { receiver.configure(4, 0); },
			"PPRF receiver accepted zero points");
		expectThrow([&] { sender.configure(std::numeric_limits<u64>::max() - 1, 1); },
			"PPRF sender accepted a depth-64 domain");
		expectThrow([&] { receiver.configure(2, std::numeric_limits<u64>::max()); },
			"PPRF receiver accepted wrapped dimensions");
	}

	// The high half of the oversized sample must affect modular reduction.
	if (pprf::reduce128Mod(0, 1, 3) != 1)
		throw UnitTestFail("PPRF 128-bit modular reduction ignored its high limb");

	// Native physical indexing must compact every valid logical leaf exactly
	// once, including ragged final subtrees.
	for (u64 domain : { 2, 4, 6, 32, 3242, 4522 })
	{
		BitVector seen(domain);
		for (u64 logical = 0; logical < domain; ++logical)
		{
			const auto physical = pprf::physicalLeafIndex(domain, logical);
			if (physical >= domain || seen[physical])
				throw UnitTestFail("PPRF physical leaf mapping is not a bijection");
			seen[physical] = 1;
		}
	}

	PRNG prng(CCBlock);
	AlignedUnVector<block> noValue;

	// Reconfiguration removes the prior active paths, and incomplete state is
	// rejected before raw matrix indexing.
	{
		RegularPprfReceiver<block> receiver;
		receiver.configure(8, 1);
		receiver.sampleChoiceBits(prng);
		receiver.configure(8, 1);
		expectThrow([&] { (void)receiver.getPoints(PprfOutputFormat::ByTreeIndex); },
			"PPRF receiver retained choices across configuration");

		auto sockets = cp::LocalAsyncSocket::makePair();
		AlignedUnVector<block> output(8);
		auto protocol = receiver.expand(
			sockets[1], output, PprfOutputFormat::ByTreeIndex, false, 1);
		expectThrow([&] { macoro::sync_wait(std::move(protocol)); },
			"PPRF receiver expanded without base OTs or choices");
	}

	// Local preflight failures do not consume unused OTs, while a failure
	// after expansion begins consumes the complete reserved set.
	{
		RegularPprfSender<block> sender;
		sender.configure(4, 1);
		std::vector<std::array<block, 2>> base(sender.baseOtCount());
		prng.get(base.data(), base.size());
		sender.setBase(base);

		auto sockets = cp::LocalAsyncSocket::makePair();
		AlignedUnVector<block> output;
		auto missingCallback = sender.expand(
			sockets[0], noValue, prng.get(), output,
			PprfOutputFormat::Callback, false, 1);
		expectThrow([&] { macoro::sync_wait(std::move(missingCallback)); },
			"PPRF sender accepted callback output without a callback");
		if (!sender.hasBaseOts())
			throw UnitTestFail("PPRF preflight failure consumed unused base OTs");

		auto callbackSockets = cp::LocalAsyncSocket::makePair();
		sender.mOutputFn = [](u64, AlignedUnVector<block>&) {
			throw std::runtime_error("intentional callback failure");
		};
		auto failingCallback = sender.expand(
			callbackSockets[0], noValue, prng.get(), output,
			PprfOutputFormat::Callback, false, 1);
		expectThrow([&] { macoro::sync_wait(std::move(failingCallback)); },
			"PPRF sender callback failure did not propagate");
		if (sender.hasBaseOts())
			throw UnitTestFail("PPRF sender retained used base OTs after failure");
	}

	// A malformed correction message consumes receiver OTs on the exception
	// path instead of leaving a retryable partially used set.
	{
		RegularPprfReceiver<block> receiver;
		receiver.configure(4, 1);
		receiver.sampleChoiceBits(prng);
		std::vector<block> base(receiver.baseOtCount());
		prng.get(base.data(), base.size());
		receiver.setBase(base);

		auto sockets = cp::LocalAsyncSocket::makePair();
		AlignedUnVector<block> output(4);
		auto honest = receiver.expand(
			sockets[1], output, PprfOutputFormat::ByTreeIndex, false, 1);
		auto malformedProtocol = [&]() -> task<> {
			std::vector<u8> malformed(1);
			co_await sockets[0].send(std::move(malformed));
		};
		auto malformed = malformedProtocol();
		expectThrow([&] { eval(honest, malformed); },
			"PPRF receiver accepted a malformed correction message");
		if (receiver.hasBaseOts())
			throw UnitTestFail("PPRF receiver retained used base OTs after failure");
	}

	// Stationary expansion validates both public vectors before it writes or
	// initializes retained protocol state.
	{
		StationaryPprfSender<block> sender;
		sender.configure(4, 1);
		auto sockets = cp::LocalAsyncSocket::makePair();
		AlignedUnVector<block> output(4);
		auto missingValue = sender.expand(
			sockets[0], noValue, prng.get(), output,
			PprfOutputFormat::ByTreeIndex, true, 1);
		expectThrow([&] { macoro::sync_wait(std::move(missingValue)); },
			"Stationary PPRF sender accepted a missing value");

		AlignedUnVector<block> value(1);
		AlignedUnVector<block> shortOutput(3);
		auto shortExpansion = sender.expand(
			sockets[0], value, prng.get(), shortOutput,
			PprfOutputFormat::ByTreeIndex, true, 1);
		expectThrow([&] { macoro::sync_wait(std::move(shortExpansion)); },
			"Stationary PPRF sender accepted a short output");

		StationaryPprfReceiver<block> receiver;
		receiver.configure(4, 1);
		auto shortReceive = receiver.expand(
			sockets[1], shortOutput,
			PprfOutputFormat::ByTreeIndex, true, 1);
		expectThrow([&] { macoro::sync_wait(std::move(shortReceive)); },
			"Stationary PPRF receiver accepted a short output");
	}

	// Once stationary shares have been fixed, the receiver cannot replace
	// their punctures. Clear removes both retained shares and counters.
	{
		StationaryPprfSender<block> sender;
		StationaryPprfReceiver<block> receiver;
		sender.configure(4, 1);
		receiver.configure(4, 1);
		auto choices = receiver.sampleChoiceBits(prng);
		std::vector<std::array<block, 2>> sendBase(sender.baseOtCount());
		std::vector<block> recvBase(receiver.baseOtCount());
		prng.get(sendBase.data(), sendBase.size());
		for (u64 i = 0; i < recvBase.size(); ++i)
			recvBase[i] = sendBase[i][choices[i]];
		sender.setBase(sendBase);
		receiver.setBase(recvBase);

		auto sockets = cp::LocalAsyncSocket::makePair();
		AlignedUnVector<block> value(1), senderOutput(4), receiverOutput(4);
		auto send = sender.expand(
			sockets[0], value, prng.get(), senderOutput,
			PprfOutputFormat::ByTreeIndex, true, 1);
		auto recv = receiver.expand(
			sockets[1], receiverOutput,
			PprfOutputFormat::ByTreeIndex, true, 1);
		eval(send, recv);

		expectThrow([&] { receiver.setChoiceBits(choices); },
			"Stationary PPRF receiver changed fixed punctures");
		sender.clear();
		receiver.clear();
		if (sender.mShare.size() || receiver.mShare.size() ||
			sender.mExpandCounter || receiver.mExpandCounter)
			throw UnitTestFail("Stationary PPRF clear retained expansion state");
	}
#else
	throw UnitTestSkipped("ENABLE_SILENTOT not defined.");
#endif
}


template<
	typename S, typename R,
	typename F, typename G, typename Ctx>
void Pprf_test_impl(
	u64 domain,
	u64 numPoints,
	bool program,
	PprfOutputFormat  format,
	bool eagerSend,
	bool verbose)
{

	auto threads = 1;
	PRNG prng(CCBlock);
	using Vec = typename Ctx::template Vec<F>;

	auto sockets = cp::LocalAsyncSocket::makePair();

	S sender;
	R recver;
	Vec delta;
	Ctx ctx;
	auto seed = prng.get<block>();
	ctx.resize(delta, numPoints * program);
	for (u64 i = 0; i < delta.size(); ++i)
		ctx.fromBlock(delta[i], seed);

	sender.configure(domain, numPoints);
	recver.configure(domain, numPoints);

	auto numOTs = sender.baseOtCount();
	std::vector<std::array<block, 2>> sendOTs(numOTs);
	std::vector<block> recvOTs(numOTs);
	BitVector recvBits = recver.sampleChoiceBits(prng);

	prng.get(sendOTs.data(), sendOTs.size());
	for (u64 i = 0; i < numOTs; ++i)
		recvOTs[i] = sendOTs[i][recvBits[i]];

	sender.setBase(sendOTs);
	recver.setBase(recvOTs);

	Vec a(numPoints * domain), a2;
	Vec b(numPoints * domain), b2;
	if (format == PprfOutputFormat::Callback)
	{
		a2 = std::move(a);
		b2 = std::move(b);
		a = {};
		b = {};
		sender.mOutputFn = [&](u64 treeIdx, Vec& data) {
			auto offset = treeIdx * domain;
			std::copy(data.begin(), data.end(), b2.begin() + offset);
			};
		recver.mOutputFn = [&](u64 treeIdx, Vec& data) {
			auto offset = treeIdx * domain;
			std::copy(data.begin(), data.end(), a2.begin() + offset);
			};
	}

	std::vector<u64> points(numPoints);
	recver.getPoints(points, format);
	sender.mEagerSend = eagerSend;
	recver.mEagerSend = eagerSend;

	// a = b + points * delta
	auto p0 = sender.expand(sockets[0], delta, prng.get(), b, format, program, threads);
	auto p1 = recver.expand(sockets[1], a, format, program, threads);


	eval(p0, p1);


	if (format == PprfOutputFormat::Callback)
	{
		a = std::move(a2);
		b = std::move(b2);
	}

	switch (format)
	{
	case osuCrypto::PprfOutputFormat::ByLeafIndex:
	case osuCrypto::PprfOutputFormat::ByTreeIndex:
	{

		bool failed = false;
		for (u64 j = 0; j < numPoints; ++j)
		{
			for (u64 i = 0; i < domain; ++i)
			{
				u64 idx = format == osuCrypto::PprfOutputFormat::ByTreeIndex ?
					j * domain + i :
					i * numPoints + j;

				F exp;

				if (points[j] == i)
				{
					if (program)
						ctx.plus(exp, b[idx], delta[j]);
					else
						ctx.zero(&exp, &exp + 1);
				}
				else
					exp = b[idx];

				if (program && exp != a[idx])
				{
					failed = true;

					if (verbose)
						std::cout << Color::Red;
				}
				if (verbose)
				{
					std::cout << "r[" << j << "][" << i << "] " << exp << " " << ctx.str(a[idx]);
					if (points[j] == i)
						std::cout << " < ";

					std::cout << std::endl << Color::Default;
				}
			}
			if (verbose)
				std::cout << "\n";
		}

		if (failed)
			throw RTE_LOC;

		break;
	}
	case osuCrypto::PprfOutputFormat::ByPhysicalIndex:
	case osuCrypto::PprfOutputFormat::Callback:
	{

		bool failed = false;
		std::vector<std::size_t> index(points.size());
		std::iota(index.begin(), index.end(), 0);
		std::sort(index.begin(), index.end(),
			[&](std::size_t i, std::size_t j) { return points[i] < points[j]; });

		auto iIter = index.begin();
		auto leafIdx = points[*iIter];
		F deltaVal;
		ctx.zero(&deltaVal, &deltaVal + 1);
		if (program)
			deltaVal = delta[*iIter];

		++iIter;
		for (u64 j = 0; j < a.size(); ++j)
		{
			F exp, act;

			// a = b + points * delta

			// act = a - b 
			//     = point * delta
			ctx.minus(act, a[j], b[j]);
			ctx.zero(&exp, &exp + 1);
			bool active = false;
			if (j == leafIdx)
			{
				active = true;
				if (program)
					ctx.copy(exp, deltaVal);
				else
					ctx.minus(exp, exp, b[j]);
			}

			if (exp != act)
			{
				failed = true;
				if (verbose)
					std::cout << Color::Red;
			}

			if (verbose)
			{
				std::cout << j << " exp " << ctx.str(exp) << " " << ctx.str(act)
					<< " a " << ctx.str(a[j]) << " b " << ctx.str(b[j]);

				if (active)
					std::cout << " < " << deltaVal;

				std::cout << std::endl << Color::Default;
			}

			if (j == leafIdx)
			{
				if (iIter != index.end())
				{
					leafIdx = points[*iIter];
					if (program)
						deltaVal = delta[*iIter];
					++iIter;
				}
			}
		}

		if (failed)
			throw RTE_LOC;
		break;
	}
	default:
		break;
	}


}

template<typename F, typename Ctx>
void RegularPprf_test_impl(
	u64 domain,
	u64 numPoints,
	bool program,
	PprfOutputFormat  format,
	bool eagerSend,
	bool verbose)
{
	Pprf_test_impl<
		RegularPprfSender<F, Ctx>,
		RegularPprfReceiver<F, Ctx>,
		F, F, Ctx>(
			domain,
			numPoints,
			program,
			format,
			eagerSend,
			verbose);
}

template<typename F, typename Ctx>
void HalfTreePprf_test_impl(
	u64 domain,
	u64 numPoints,
	bool program,
	PprfOutputFormat format,
	bool eagerSend,
	bool verbose)
{
	Pprf_test_impl<
		HalfTreePprfSender<F, Ctx>,
		HalfTreePprfReceiver<F, Ctx>,
		F, F, Ctx>(
			domain,
			numPoints,
			program,
			format,
			eagerSend,
			verbose);
}

void HalfTreePprf_test(const oc::CLP& cmd)
{
#if defined(ENABLE_SILENTOT) || defined(ENABLE_SILENT_VOLE)
	// A receiver puncturing the left half learns the right sibling from its
	// correction and OT. The old AES(parent) right child let it decrypt that
	// sibling, reconstruct the punctured leaf, and recover the programmed value.
	{
		HalfTreePprfSender<block, CoeffCtxGF2> sender;
		HalfTreePprfReceiver<block, CoeffCtxGF2> receiver;
		sender.configure(4, 1);
		receiver.configure(4, 1);
		const block root(0x12345678ull, 0x9abcdef0ull);
		const block delta(0x33ull, 0x44ull);
		std::array<std::array<block, 2>, 2> base{{
			{ block(1, 2), block(3, 4) },
			{ block(5, 6), block(7, 8) }
		}};
		sender.setBase(base);
		sender.mValue = { delta };
		BitVector choices(2); // Puncture leaf zero.
		receiver.setChoiceBits(choices);
		std::array<block, 2> receiverBase{ base[0][0], base[1][0] };
		receiver.setBase(receiverBase);

		CoeffCtxGF2 ctx;
		auto senderOutput = ctx.makeVec<block>(4);
		auto receiverOutput = ctx.makeVec<block>(4);
		auto callbackLeaves = ctx.makeVec<block>(0);
		std::array<std::array<block, 2>, 1> corrections{};
		std::array<u8, 4 * sizeof(block)> leafMessages{};
		sender.expandOne<PprfOutputFormat::ByTreeIndex>(
			root, 0, true, {}, senderOutput, callbackLeaves,
			corrections, leafMessages, ctx);
		receiver.expandOne<PprfOutputFormat::ByTreeIndex>(
			0, true, {}, receiverOutput, callbackLeaves,
			corrections, leafMessages, 0, ctx);

		const block rightSibling = corrections[0][1] ^ receiverBase[1];
		const block guessedRoot =
			AESDec(mAesFixedKey.getKey()).ecbDecBlock(rightSibling);
		const block oldLeft =
			mAesFixedKey.ecbEncBlock(guessedRoot) ^ guessedRoot;
		const block guessedLeaf = gGgmAes[0].hashBlock(oldLeft);
		if (guessedRoot == root || guessedLeaf == senderOutput[0] ||
			(receiverOutput[0] ^ guessedLeaf) == delta)
			throw RTE_LOC;
	}

	// Check the CCR hash against a word-based reference independent of the
	// SIMD orthomorphism. Include every basis vector and random parents.
	PRNG prng(block(188, 1));
	for (u64 batch = 0; batch < 32; ++batch)
	{
		std::array<block, 8> parents, left, right;
		prng.get(parents.data(), parents.size());
		if (batch < 16)
		{
			for (u64 lane = 0; lane < 8; ++lane)
			{
				const auto bit = batch * 8 + lane;
				parents[lane] = bit < 64 ? block(0, u64{ 1 } << bit)
					: block(u64{ 1 } << (bit - 64), 0);
			}
		}
		block leftSum = prng.get<block>(), rightSum = prng.get<block>();
		block expectedLeftSum = leftSum, expectedRightSum = rightSum;
		pprf::expandHalfTree8(mAesFixedKey, parents.data(), left.data(),
			right.data(), leftSum, rightSum);
		for (u64 lane = 0; lane < 8; ++lane)
		{
			const auto words = parents[lane].get<u64>();
			const block sigma(words[1] ^ words[0], words[1]);
			const block expectedLeft = mAesFixedKey.ecbEncBlock(sigma) ^ sigma;
			const block expectedRight = parents[lane] ^ expectedLeft;
			if (pprf::halfTreeSigma(parents[lane]) != sigma ||
				pprf::halfTreeHash(mAesFixedKey, parents[lane]) != expectedLeft ||
				left[lane] != expectedLeft || right[lane] != expectedRight)
				throw RTE_LOC;
			expectedLeftSum = expectedLeftSum ^ expectedLeft;
			expectedRightSum = expectedRightSum ^ expectedRight;
		}
		if (leftSum != expectedLeftSum || rightSum != expectedRightSum)
			throw RTE_LOC;
		// Test both preparation backends, including addresses aligned to 16
		// but not necessarily 32 bytes and nonzero final-round corrections.
		const block lastKey = prng.get<block>();
		for (u64 offset = 0; offset < 7; ++offset)
		{
			std::array<block, 2> prepared, scalar;
			pprf::prepareHalfTree2(parents.data() + offset, prepared.data(), lastKey);
			pprf::prepareHalfTree2<false>(parents.data() + offset, scalar.data(), lastKey);
			for (u64 lane = 0; lane < 2; ++lane)
			{
				const auto words = parents[offset + lane].get<u64>();
				const block expected = block(words[1] ^ words[0], words[1]) ^ lastKey;
				if (prepared[lane] != expected || scalar[lane] != expected)
					throw RTE_LOC;
			}
		}
	}

	// Check the level pipeline, including empty input, prologue-only levels,
	// and its final batch, against independent scalar hashes and nonzero sums.
	for (u64 width : { 0, 1, 2, 3, 8, 17 })
	{
		AES aes(prng.get<block>());
		pprf::ExpandTreeBuffer parents(width), children(2 * width);
		for (auto& parent : parents)
			prng.get(parent.data(), parent.size());
		block leftSum = prng.get<block>(), rightSum = prng.get<block>();
		block expectedLeftSum = leftSum, expectedRightSum = rightSum;
		pprf::expandHalfTreeLevel(aes, parents, children, leftSum, rightSum);
		for (u64 i = 0; i < width; ++i)
		{
			for (u64 lane = 0; lane < 8; ++lane)
			{
				const auto words = parents[i][lane].get<u64>();
				const block sigma(words[1] ^ words[0], words[1]);
				const block left = aes.ecbEncBlock(sigma) ^ sigma;
				const block right = left ^ parents[i][lane];
				if (children[2 * i][lane] != left || children[2 * i + 1][lane] != right)
					throw RTE_LOC;
				expectedLeftSum = expectedLeftSum ^ left;
				expectedRightSum = expectedRightSum ^ right;
			}
		}
		if (leftSum != expectedLeftSum || rightSum != expectedRightSum)
			throw RTE_LOC;
	}

	const auto verbose = cmd.isSet("v");
	for (auto domain : { 2, 4, 8, 16, 32, 3242 })
	{
		for (auto format : {
			PprfOutputFormat::ByLeafIndex,
			PprfOutputFormat::ByTreeIndex,
			PprfOutputFormat::ByPhysicalIndex,
			PprfOutputFormat::Callback })
		{
			for (auto program : { false, true })
			{
				for (auto eager : { false, true })
				{
					HalfTreePprf_test_impl<block, CoeffCtxGF2>(
						domain, 8, program, format, eager, verbose);
					HalfTreePprf_test_impl<u64, CoeffCtxInteger>(
						domain, 8, program, format, eager, verbose);
				}
			}
		}
	}
#else
	throw UnitTestSkipped("ENABLE_SILENTOT not defined.");
#endif
}

//template<
//    typename F, typename Ctx>
//void StationaryPprf_test_impl(
//    u64 domain,
//    u64 numPoints,
//    bool program,
//    PprfOutputFormat  format,
//    bool eagerSend,
//    bool verbose)
//{
//
//    Pprf_test_impl<
//        StationaryPprfSender<F, F, Ctx>,
//        StationaryPprfReceiver<F, F, Ctx>,
//        F, F, Ctx>(
//            domain,
//            numPoints,
//            program,
//            format,
//            eagerSend,
//            verbose);
//}

namespace
{
	struct RawXorTestCtx : CoeffCtxGF2
	{
		static constexpr bool blockCopyIsTrivialAndAdditionIsXor = true;
	};

	template<bool Sender>
	void checkCompactXorLeaves()
	{
		PRNG prng(CCBlock);
		RawXorTestCtx ctx;
		for (u64 domain = 10; domain <= 256; domain += 2)
		{
			AlignedUnVector<AlignedArray<block, 8>> parents(pprf::paddedDomain(domain) / 16);
			std::vector<block> output(domain + 2, CCBlock);
			std::array<block, 2> sums{prng.get<block>(), prng.get<block>()};
			auto expectedSums = sums;
			std::vector<block> expected = output;
			u64 next = 1;
			for (u64 p = 0; p < parents.size(); ++p)
			{
				prng.get(parents[p].data(), 8);
				for (u64 side = 0; side < 2; ++side)
					for (u64 lane = 0; lane < 8; ++lane)
					{
						const block h = gGgmAes[side].hashBlock(parents[p][lane]);
						expectedSums[side] ^= h;
						if (lane * (2 * parents.size()) + 2 * p + side < domain)
							expected[next++] = h;
					}
			}
			const auto written = pprf::hashPhysicalBlockLeaves<Sender>(parents, domain, output.data() + 1, sums, ctx);
			if (written != domain || sums != expectedSums || output != expected)
				throw std::runtime_error("Compact XOR leaves disagree with the scalar hashes");
		}
	}
}

void RegularPprf_PhysicalIndex_test(const CLP& cmd)
{
	checkCompactXorLeaves<true>();
	checkCompactXorLeaves<false>();
	auto f = PprfOutputFormat::ByPhysicalIndex;
	auto v = cmd.isSet("v");
	// The physical block path also supports coefficient addition other than XOR.
	for (bool program : {false, true})
		for (bool eager : {false, true})
			RegularPprf_test_impl<block, CoeffCtxInteger>(210, 17, program, f, eager, v);
	for (auto d : { 32,3242 }) for (auto n : { 8, 128 }) for (auto p : { true, false }) for (auto e : { true, false })
	{
		RegularPprf_test_impl<u64, CoeffCtxInteger>(d, n, p, f, e, v);
		RegularPprf_test_impl<block, CoeffCtxGF2>(d, n, p, f, e, v);
	}
}



void RegularPprf_ByLeafIndex_test(const CLP& cmd)
{
#if defined(ENABLE_SILENTOT) || defined(ENABLE_SILENT_VOLE)

	auto f = PprfOutputFormat::ByLeafIndex;
	auto v = cmd.isSet("v");
	for (auto d : { 32,3242 }) for (auto n : { 8, 128 }) for (auto p : { true/*, false */ }) for (auto e : { true/*, false */ })
	{
		RegularPprf_test_impl<u64, CoeffCtxInteger>(d, n, p, f, e, v);
		RegularPprf_test_impl<block, CoeffCtxGF2>(d, n, p, f, e, v);
	}
#else
	throw UnitTestSkipped("ENABLE_SILENTOT not defined.");
#endif
}



void RegularPprf_ByTreeIndex_test(const oc::CLP& cmd)
{
#if defined(ENABLE_SILENTOT) || defined(ENABLE_SILENT_VOLE)


	auto f = PprfOutputFormat::ByTreeIndex;
	auto v = cmd.isSet("v");
	for (auto d : { 32,3242 }) for (auto n : { 8, 19 }) for (auto p : { true/*, false*/ })
	{
		RegularPprf_test_impl<u64, CoeffCtxInteger>(d, n, p, f, false, v);
		RegularPprf_test_impl<block, CoeffCtxGF2>(d, n, p, f, false, v);
	}

#else
	throw UnitTestSkipped("ENABLE_SILENTOT not defined.");
#endif
}



void RegularPprf_callback_test(const oc::CLP& cmd)
{
#if defined(ENABLE_SILENTOT) || defined(ENABLE_SILENT_VOLE)

	auto f = PprfOutputFormat::Callback;
	auto v = cmd.isSet("v");
	for (auto d : { 32,3242 }) for (auto n : { 8, 128 }) for (auto p : { true/*, false */ })
	{
		RegularPprf_test_impl<u64, CoeffCtxInteger>(d, n, p, f, false, v);
		RegularPprf_test_impl<block, CoeffCtxGF2>(d, n, p, f, false, v);
	}
#else
	throw UnitTestSkipped("ENABLE_SILENTOT not defined.");
#endif
}





template<
	//typename S, typename R,
	typename F, typename Ctx>
void StationaryPprf_test_impl(
	u64 domain,
	u64 numPoints,
	bool program,
	PprfOutputFormat  format,
	bool eagerSend,
	bool verbose)
{

	auto threads = 1;
	PRNG prng(CCBlock);
	using Vec = typename Ctx::template Vec<F>;

	auto sockets = cp::LocalAsyncSocket::makePair();

	StationaryPprfSender<F, Ctx> sender;
	StationaryPprfReceiver<F, Ctx> recver;
	Vec delta;
	Ctx ctx;
	auto seed = prng.get<block>();
	ctx.resize(delta, numPoints * program);
	for (u64 i = 0; i < delta.size(); ++i)
	{
		//delta[i] = F(1);
		ctx.fromBlock(delta[i], seed);
	}

	sender.configure(domain, numPoints);
	recver.configure(domain, numPoints);

	auto numOTs = sender.baseOtCount();
	std::vector<std::array<block, 2>> sendOTs(numOTs);
	std::vector<block> recvOTs(numOTs);
	BitVector recvBits = recver.sampleChoiceBits(prng);

	prng.get(sendOTs.data(), sendOTs.size());
	for (u64 i = 0; i < numOTs; ++i)
		recvOTs[i] = sendOTs[i][recvBits[i]];

	sender.setBase(sendOTs);
	recver.setBase(recvOTs);

	Vec a(numPoints * domain), a2;
	Vec b(numPoints * domain), b2;
	//if (format == PprfOutputFormat::Callback)
	//{
	//    a2 = std::move(a);
	//    b2 = std::move(b);
	//    a = {};
	//    b = {};
	//    sender.mOutputFn = [&](u64 treeIdx, Vec& data) {
	//        auto offset = treeIdx * domain;
	//        std::copy(data.begin(), data.end(), b2.begin() + offset);
	//        };
	//    recver.mOutputFn = [&](u64 treeIdx, Vec& data) {
	//        auto offset = treeIdx * domain;
	//        std::copy(data.begin(), data.end(), a2.begin() + offset);
	//        };
	//}

	std::vector<u64> points(numPoints);
	recver.getPoints(points, format);


	for (u64 jj = 0; jj < 3; ++jj)
	{

		// a = b + points * delta
		auto p0 = sender.expand(sockets[0], delta, prng.get(), b, format, program, threads);
		auto p1 = recver.expand(sockets[1], a, format, program, threads);


		eval(p0, p1);


		//if (format == PprfOutputFormat::Callback)
		//{
		//    a = std::move(a2);
		//    b = std::move(b2);
		//}

		switch (format)
		{
		case osuCrypto::PprfOutputFormat::ByLeafIndex:
		case osuCrypto::PprfOutputFormat::ByTreeIndex:
		{

			bool failed = false;
			for (u64 j = 0; j < numPoints; ++j)
			{
				for (u64 i = 0; i < domain; ++i)
				{
					u64 idx = format == osuCrypto::PprfOutputFormat::ByTreeIndex ?
						j * domain + i :
						i * numPoints + j;

					F exp;

					if (points[j] == i)
					{
						if (program)
							ctx.plus(exp, b[idx], delta[j]);
						else
							ctx.zero(&exp, &exp + 1);
					}
					else
						exp = b[idx];

					if (program && exp != a[idx])
					{
						failed = true;

						if (verbose)
							std::cout << Color::Red;
					}
					if (verbose)
					{
						std::cout << "r[" << j << "][" << i << "] " << exp << " " << ctx.str(a[idx]);
						if (points[j] == i)
							std::cout << " < ";

						std::cout << std::endl << Color::Default;
					}
				}
				if (verbose)
					std::cout << "\n";
			}

			if (failed)
				throw RTE_LOC;

			break;
		}
		case osuCrypto::PprfOutputFormat::ByPhysicalIndex:
			//case osuCrypto::PprfOutputFormat::Callback:
		{

			bool failed = false;
			std::vector<std::size_t> index(points.size());
			std::iota(index.begin(), index.end(), 0);
			std::sort(index.begin(), index.end(),
				[&](std::size_t i, std::size_t j) { return points[i] < points[j]; });

			auto iIter = index.begin();
			auto leafIdx = points[*iIter];
			F deltaVal;
			ctx.zero(&deltaVal, &deltaVal + 1);
			if (program)
				deltaVal = delta[*iIter];

			++iIter;
			for (u64 j = 0; j < a.size(); ++j)
			{
				F exp, act;

				// a = b + points * delta

				// act = a - b 
				//     = point * delta
				ctx.minus(act, a[j], b[j]);
				ctx.zero(&exp, &exp + 1);
				bool active = false;
				if (j == leafIdx)
				{
					active = true;
					if (program)
						ctx.copy(exp, deltaVal);
					else
						ctx.minus(exp, exp, b[j]);
				}

				if (exp != act)
				{
					failed = true;
					if (verbose)
						std::cout << Color::Red;
				}

				if (verbose)
				{
					std::cout << j << " exp " << ctx.str(exp) << " " << ctx.str(act)
						<< " a " << ctx.str(a[j]) << " b " << ctx.str(b[j]);

					if (active)
						std::cout << " < " << deltaVal;

					std::cout << std::endl << Color::Default;
				}

				if (j == leafIdx)
				{
					if (iIter != index.end())
					{
						leafIdx = points[*iIter];
						if (program)
							deltaVal = delta[*iIter];
						++iIter;
					}
				}
			}

			if (failed)
				throw RTE_LOC;
			break;
		}
		default:
			throw RTE_LOC;
			break;
		}
	}

}


void StationaryPprf_inter_test(const oc::CLP& cmd)
{
#if defined(ENABLE_SILENTOT) || defined(ENABLE_SILENT_VOLE)

	auto f = PprfOutputFormat::ByTreeIndex;
	auto v = cmd.isSet("v");
	for (auto d : { 32,342 }) for (auto n : { 8, 32 }) for (auto p : { true/*, false */ })
	{
		StationaryPprf_test_impl<u64, CoeffCtxInteger>(d, n, p, f, false, v);
		StationaryPprf_test_impl<block, CoeffCtxGF2>(d, n, p, f, false, v);
	}
#else
	throw UnitTestSkipped("ENABLE_SILENTOT not defined.");
#endif
}

// The block leaf-refresh kernel against AES::hashBlock, at tree sizes that
// exercise every step and tail (32-, 16-, 2- and 1-block).
void StationaryPprf_blockLeaves_test(const oc::CLP& cmd)
{
	PRNG prng(CCBlock);
	const AES aes(prng.get<block>());
	for (u64 treeSize : { 1, 2, 3, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 102, 210, 1680 })
	{
		const u64 numTrees = 3;
		std::vector<block> share(numTrees * treeSize), out(share.size()), sums(numTrees);
		prng.get(share.data(), share.size());
		std::vector<u64> calls;
		pprf::stationaryBlockLeafRefresh(aes, share.data(), out.data(), numTrees, treeSize,
			[&](u64 j, block sum) { calls.push_back(j); sums[j] = sum; });
		if (calls.size() != numTrees)
			throw RTE_LOC;
		for (u64 j = 0; j < numTrees; ++j)
		{
			if (calls[j] != j)
				throw RTE_LOC;
			block expectedSum = ZeroBlock;
			for (u64 i = 0; i < treeSize; ++i)
			{
				const auto expected = aes.hashBlock(share[j * treeSize + i]);
				if (out[j * treeSize + i] != expected)
					throw std::runtime_error("stationary leaf differs at size " + std::to_string(treeSize) + ". " LOCATION);
				expectedSum ^= expected;
			}
			if (sums[j] != expectedSum)
				throw std::runtime_error("stationary tree sum differs at size " + std::to_string(treeSize) + ". " LOCATION);
		}
	}
}

#else


namespace {
	void throwDisabled()
	{
		throw oc::UnitTestSkipped(
			"ENABLE_PPRF not defined. "
		);
	}
}

void RegularPprf_expandOne_test(const oc::CLP& cmd) { throwDisabled(); }
void RegularPprf_PhysicalIndex_test(const oc::CLP& cmd) { throwDisabled(); }
void RegularPprf_ByLeafIndex_test(const oc::CLP& cmd) { throwDisabled(); }
void RegularPprf_ByTreeIndex_test(const oc::CLP& cmd) { throwDisabled(); }
void RegularPprf_callback_test(const oc::CLP& cmd) { throwDisabled(); }
void Pprf_Audit_Test(const oc::CLP& cmd) { throwDisabled(); }
void StationaryPprf_inter_test(const oc::CLP& cmd) { throwDisabled(); }
void StationaryPprf_blockLeaves_test(const oc::CLP& cmd) { throwDisabled(); }
void HalfTreePprf_test(const oc::CLP& cmd) { throwDisabled(); }

#endif

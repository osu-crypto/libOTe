#pragma once
#include "cryptoTools/Common/CLP.h"
#include "cryptoTools/Common/Aligned.h"
#include <chrono>
#include "libOTe/Tools/Tools.h"

#include "libOTe/Tools/EACode/EACode.h"
#include "libOTe/Tools/ExConvCode/ExConvCode.h"
#include "libOTe/Tools/QuasiCyclicCode.h"
#include "libOTe/Tools/BlkAccCode/BlkAccCode.h"

#include "libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h"
#include "libOTe/TwoChooseOne/Silent/SilentOtExtSender.h"
#include "libOTe/Vole/Silent/SilentVoleSender.h"
#include "libOTe/Vole/Silent/SilentVoleReceiver.h"
#include "libOTe/Tools/CoeffCtx.h"
#include "libOTe/Tools/Pprf/HalfTreePprf.h"
#include "libOTe/Tools/TungstenCode/TungstenCode.h"
#include "libOTe/Tools/ExConvCodeOld/ExConvCodeOld.h"
#include "libOTe/Dpf/RegularDpf.h"
#include "libOTe/Dpf/TernaryDpf.h"
#include "libOTe/Triple/Foleage/FoleageTriple.h"
#include "libOTe/Triple/SilentOtTriple/SilentOtTriple.h"
#include "libOTe/Dpf/RevCuckooDmpf.h"
#include "libOTe/Dpf/WaterfallDmpf.h"
#include "libOTe/Dpf/SumDmpf.h"
#include "libOTe/Tools/Ntt/NttNegWrap.h"
#include "libOTe/Triple/RingLpn/RingLpnTriple.h"
#include "libOTe/Tools/Field/Fp.h"
#include "libOTe/Tools/Field/FVec.h"
#include "libOTe/Dpf/Waterfall/SerialWaksmanPermute.h"
#include "libOTe/Tools/Field/Goldilocks.h"
#include <format>

namespace osuCrypto
{


	inline void QCCodeBench(CLP& cmd)
	{

#ifdef ENABLE_BITPOLYMUL
		u64 trials = cmd.getOr("t", 10);

		// the message length of the code. 
		// The noise vector will have size n=2*k.
		// the user can use 
		//   -k X 
		// to state that exactly X rows should be used or
		//   -kk X
		// to state that 2^X rows should be used.
		u64 k = cmd.getOr("k", 1ull << cmd.getOr("kk", 10));

		u64 n = k * 2;

		// verbose flag.


		oc::Timer timer;
		QuasiCyclicCode code;
		code.init2(k, n);
		std::vector<block> c0(code.size(), ZeroBlock);
		for (auto t = 0ull; t < trials; ++t)
		{

			timer.setTimePoint("reset");
			code.dualEncode(c0);
			timer.setTimePoint("encode");
		}



		if (!cmd.isSet("quiet"))
			std::cout << timer << std::endl;
#endif
	}

	inline void EACodeBench(CLP& cmd)
	{
		u64 trials = cmd.getOr("t", 10);

		// the message length of the code. 
		// The noise vector will have size n=2*k.
		// the user can use 
		//   -k X 
		// to state that exactly X rows should be used or
		//   -kk X
		// to state that 2^X rows should be used.
		u64 k = cmd.getOr("k", 1ull << cmd.getOr("kk", 10));

		u64 n = cmd.getOr<u64>("n", k * cmd.getOr("R", 5.0));

		// the weight of the code
		u64 w = cmd.getOr("w", 7);

		// size for the accumulator (# random transitions)

		// verbose flag.
		bool v = cmd.isSet("v");


		EACode code;
		code.config(k, n, w);

		if (v)
		{
			std::cout << "n: " << code.mCodeSize << std::endl;
			std::cout << "k: " << code.mMessageSize << std::endl;
			std::cout << "w: " << code.mExpanderWeight << std::endl;
		}

		std::vector<block> x(code.mCodeSize), y(code.mMessageSize);
		Timer timer, verbose;

		if (v)
			code.setTimer(verbose);

		timer.setTimePoint("_____________________");
		for (u64 i = 0; i < trials; ++i)
		{
			code.dualEncode<block, CoeffCtxGF128>(x, y, {});
			timer.setTimePoint("encode");
		}

		std::cout << "EA " << std::endl;
		std::cout << timer << std::endl;

		if (v)
			std::cout << verbose << std::endl;
	}

	inline void ExConvCodeBench(CLP& cmd)
	{
		u64 trials = cmd.getOr("t", 10);

		// the message length of the code. 
		// The noise vector will have size n=2*k.
		// the user can use 
		//   -k X 
		// to state that exactly X rows should be used or
		//   -kk X
		// to state that 2^X rows should be used.
		u64 k = cmd.getOr("k", 1ull << cmd.getOr("kk", 10));

		u64 n = cmd.getOr<u64>("n", k * cmd.getOr("R", 2.0));

		// the weight of the code
		u64 w = cmd.getOr("w", 7);

		// size for the accumulator (# random transitions)
		u64 a = cmd.getOr("a", roundUpTo(log2ceil(n), 8));

		bool gf128 = cmd.isSet("gf128");

		// verbose flag.
		bool v = cmd.isSet("v");
		bool sys = !cmd.isSet("nosys");

		ExConvCode code;
		code.config(k, n, w, a, sys);

		if (v)
		{
			std::cout << "n: " << code.mCodeSize << std::endl;
			std::cout << "k: " << code.mMessageSize << std::endl;
			//std::cout << "w: " << code.mExpanderWeight << std::endl;
		}

		std::vector<block> x(code.mCodeSize), y(code.mMessageSize * !sys);
		Timer timer, verbose;

		if (v)
			code.setTimer(verbose);

		timer.setTimePoint("_____________________");
		for (u64 i = 0; i < trials; ++i)
		{
			if (gf128)
				code.dualEncode<block, CoeffCtxGF128>(x.begin(), {});
			else
				code.dualEncode<block, CoeffCtxGF2>(x.begin(), {});

			timer.setTimePoint("encode");
		}

		std::cout << "EC " << std::endl;
		std::cout << timer << std::endl;

		if (v)
			std::cout << verbose << std::endl;
	}

	inline void ExConvCodeOldBench(CLP& cmd)
	{
#ifdef LIBOTE_ENABLE_OLD_EXCONV

		u64 trials = cmd.getOr("t", 10);

		// the message length of the code. 
		// The noise vector will have size n=2*k.
		// the user can use 
		//   -k X 
		// to state that exactly X rows should be used or
		//   -kk X
		// to state that 2^X rows should be used.
		u64 k = cmd.getOr("k", 1ull << cmd.getOr("kk", 10));

		u64 n = cmd.getOr<u64>("n", k * cmd.getOr("R", 2.0));

		// the weight of the code
		u64 w = cmd.getOr("w", 7);

		// size for the accumulator (# random transitions)
		u64 a = cmd.getOr("a", roundUpTo(log2ceil(n), 8));

		bool gf128 = cmd.isSet("gf128");

		// verbose flag.
		bool v = cmd.isSet("v");
		bool sys = cmd.isSet("sys");

		ExConvCodeOld code;
		code.config(k, n, w, a, sys);

		if (v)
		{
			std::cout << "n: " << code.mCodeSize << std::endl;
			std::cout << "k: " << code.mMessageSize << std::endl;
			//std::cout << "w: " << code.mExpanderWeight << std::endl;
		}

		std::vector<block> x(code.mCodeSize), y(code.mMessageSize * !sys);
		Timer timer, verbose;

		if (v)
			code.setTimer(verbose);

		timer.setTimePoint("_____________________");
		for (u64 i = 0; i < trials; ++i)
		{
			code.dualEncode<block>(x);

			timer.setTimePoint("encode");
		}

		if (cmd.isSet("quiet") == false)
		{
			std::cout << "EC " << std::endl;
			std::cout << timer << std::endl;
		}
		if (v)
			std::cout << verbose << std::endl;
#else
		std::cout << "LIBOTE_ENABLE_OLD_EXCONV = false" << std::endl;
#endif
	}


	inline void PprfBench(CLP& cmd)
	{

#ifdef ENABLE_SILENTOT

		try
		{
			auto run = [&]<typename Sender, typename Receiver>(const char* name)
			{
				using Ctx = CoeffCtxGF2;
				Receiver recver;
				Sender sender;

				u64 trials = cmd.getOr("t", 10);
				u64 w = cmd.getOr("w", 32);
				u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 14));

				PRNG prng0(ZeroBlock), prng1(ZeroBlock);
				auto sock = coproto::LocalAsyncSocket::makePair();

				Timer rTimer;
				auto s = rTimer.setTimePoint("start");
				auto ctx = Ctx{};
				auto vals = Ctx::Vec<block>(w);
				auto out0 = Ctx::Vec<block>(n / w * w);
				auto out1 = Ctx::Vec<block>(n / w * w);

				for (u64 t = 0; t < trials; ++t)
				{
					sender.configure(n / w, w);
					recver.configure(n / w, w);

					std::vector<std::array<block, 2>> baseSend(sender.baseOtCount());
					std::vector<block> baseRecv(sender.baseOtCount());
					BitVector baseChoice(sender.baseOtCount());
					sender.setBase(baseSend);
					recver.setBase(baseRecv);
					recver.setChoiceBits(baseChoice);

					auto p0 = sender.expand(sock[0], vals, prng0.get(), out0, PprfOutputFormat::ByPhysicalIndex, true, 1, ctx);
					auto p1 = recver.expand(sock[1], out1, PprfOutputFormat::ByPhysicalIndex, true, 1, ctx);

					rTimer.setTimePoint("r start");
					coproto::sync_wait(macoro::when_all_ready(
						std::move(p0), std::move(p1)));
					rTimer.setTimePoint("r done");
				}
				auto e = rTimer.setTimePoint("end");

				auto time = std::chrono::duration_cast<std::chrono::milliseconds>(e - s).count();
				auto avgTime = time / double(trials);
				auto timePer512 = avgTime / n * 512;
				std::cout << name << " PPRF, OT n:" << n << ", " <<
					avgTime << "ms/batch, " << timePer512 << "ms/512ot" << std::endl;

				std::cout << rTimer << std::endl;
				std::cout << sock[0].bytesReceived() / trials << " " << sock[1].bytesReceived() / trials << " bytes per " << std::endl;
			};

			if (cmd.isSet("halfTree"))
				run.template operator()<
					HalfTreePprfSender<block, CoeffCtxGF2>,
					HalfTreePprfReceiver<block, CoeffCtxGF2>>("half-tree");
			else
				run.template operator()<
					RegularPprfSender<block, CoeffCtxGF2>,
					RegularPprfReceiver<block, CoeffCtxGF2>>("regular");
		}
		catch (std::exception& e)
		{
			std::cout << e.what() << std::endl;
		}
#else
		std::cout << "ENABLE_SILENTOT = false" << std::endl;
#endif
	}

	inline void TungstenCodeBench(CLP& cmd)
	{
		u64 trials = cmd.getOr("t", 10);

		// the message length of the code. 
		// The noise vector will have size n=2*k.
		// the user can use 
		//   -k X 
		// to state that exactly X rows should be used or
		//   -kk X
		// to state that 2^X rows should be used.
		u64 k = cmd.getOr("k", 1ull << cmd.getOr("kk", 10));

		u64 n = cmd.getOr<u64>("n", k * cmd.getOr("R", 2.0));

		// verbose flag.
		bool v = cmd.isSet("v");

		experimental::TungstenCode code;
		code.config(k, n);
		code.mNumIter = cmd.getOr("iter", 2);

		if (v)
		{
			std::cout << "n: " << code.mCodeSize << std::endl;
			std::cout << "k: " << code.mMessageSize << std::endl;
		}

		AlignedUnVector<block> x(code.mCodeSize);
		Timer timer, verbose;


		timer.setTimePoint("_____________________");
		for (u64 i = 0; i < trials; ++i)
		{
			code.dualEncode<block, CoeffCtxGF2>(x.data(), {});

			timer.setTimePoint("encode");
		}

		if (cmd.isSet("quiet") == false)
		{
			std::cout << "tungsten " << std::endl;
			std::cout << timer << std::endl;
		}
		if (v)
			std::cout << verbose << std::endl;
	}

	inline void BlkAccCodeBench(CLP& cmd)
	{
		u64 trials = cmd.getOr("t", 10);

		// the message length of the code. 
		// The noise vector will have size n=2*k.
		// the user can use 
		//   -k X 
		// to state that exactly X rows should be used or
		//   -kk X
		// to state that 2^X rows should be used.
		u64 k = cmd.getOr("k", 1ull << cmd.getOr("kk", 10));

		u64 n = cmd.getOr<u64>("n", k * cmd.getOr("R", 2.0));

		u64 sigma = cmd.getOr("sigma", 32);
		u64 dpeth = cmd.getOr("depth", 3);

		auto blk = cmd.isSet("blk");

		// verbose flag.
		bool v = cmd.isSet("v");

		BlkAccCode code;
		code.init(k, n, sigma, dpeth);

		if (v)
		{
			std::cout << "n: " << code.mN << std::endl;
			std::cout << "k: " << code.mK << std::endl;
		}

		AlignedUnVector<block> x(code.mN);
		Timer timer, verbose;


		timer.setTimePoint("_____________________");
		for (u64 i = 0; i < trials; ++i)
		{
			//if(blk)
			//	code.dualEncodeBlk(x.data());
			//else
			code.dualEncode<block, CoeffCtxGF2>(x.data(), {});

			timer.setTimePoint("encode");
		}

		if (cmd.isSet("quiet") == false)
		{
			std::cout << "tungsten " << std::endl;
			std::cout << timer << std::endl;
		}
		if (v)
			std::cout << verbose << std::endl;
	}


	inline void transpose(const CLP& cmd)
	{
#ifdef ENABLE_AVX
		u64 trials = cmd.getOr("trials", 1ull << 18);
		{

			AlignedArray<block, 128> data;

			Timer timer;
			auto startEklundh = timer.setTimePoint("b");

			for (u64 i = 0; i < trials; ++i)
			{
				eklundh_transpose128(data.data());
			}

			auto start0 = timer.setTimePoint("b");

			for (u64 i = 0; i < trials; ++i)
			{
				avx_transpose128(data.data());
			}

			auto end0 = timer.setTimePoint("b");


			for (u64 i = 0; i < trials; ++i)
			{
				sse_transpose128(data.data());
			}

			auto end1 = timer.setTimePoint("b");

			std::cout << "eklundh " << std::chrono::duration_cast<std::chrono::milliseconds>(start0 - startEklundh).count() << std::endl;
			std::cout << "avx " << std::chrono::duration_cast<std::chrono::milliseconds>(end0 - start0).count() << std::endl;
			std::cout << "sse " << std::chrono::duration_cast<std::chrono::milliseconds>(end1 - end0).count() << std::endl;
		}

		{
			AlignedArray<block, 1024> data;

			Timer timer;
			auto start1 = timer.setTimePoint("b");

			for (u64 i = 0; i < trials * 8; ++i)
			{
				avx_transpose128(data.data());
			}


			auto start0 = timer.setTimePoint("b");

			for (u64 i = 0; i < trials; ++i)
			{
				avx_transpose128x1024(data.data());
			}

			auto end0 = timer.setTimePoint("b");


			for (u64 i = 0; i < trials; ++i)
			{
				sse_transpose128x1024(data.data());
			}

			auto end1 = timer.setTimePoint("b");

			std::cout << "avx " << std::chrono::duration_cast<std::chrono::milliseconds>(start0 - start1).count() << std::endl;
			std::cout << "avx " << std::chrono::duration_cast<std::chrono::milliseconds>(end0 - start0).count() << std::endl;
			std::cout << "sse " << std::chrono::duration_cast<std::chrono::milliseconds>(end1 - end0).count() << std::endl;
		}
#endif
	}


	inline void SilentOtBench(const CLP& cmd)
	{
#ifdef ENABLE_SILENTOT

		try
		{

			SilentOtExtSender sender;
			SilentOtExtReceiver recver;

			u64 trials = cmd.getOr("t", 10);

			u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 20));
			MultType multType = (MultType)cmd.getOr("m", (int)MultType::BlkAcc3x32);
			std::cout << multType << std::endl;

			PRNG prng0(ZeroBlock), prng1(ZeroBlock);
			block delta = prng0.get();

			auto sock = coproto::LocalAsyncSocket::makePair();

			Timer sTimer;
			Timer rTimer;
			recver.setTimer(rTimer);
			sender.setTimer(sTimer);
			sTimer.setTimePoint("start");
			auto s = rTimer.setTimePoint("start");

			macoro::thread_pool pool0, pool1;
			auto w0 = pool0.make_work();
			auto w1 = pool1.make_work();
			pool0.create_thread();
			pool1.create_thread();

			auto noise = cmd.isSet("stationary") ? SdNoiseDistribution::Stationary : SdNoiseDistribution::Regular;

			sender.configure(n, 2, 1, SilentSecType::SemiHonest, noise, multType);
			recver.configure(n, 2, 1, SilentSecType::SemiHonest, noise, multType);

			std::cout << "sender " << sender.mNoiseVecSize << " " << sender.mNumPartitions << " " << sender.mSizePer << std::endl;
			std::cout << "recver " << recver.mNoiseVecSize << " " << recver.mNumPartitions << " " << recver.mSizePer << std::endl;

			for (u64 t = 0; t < trials; ++t)
			{

				auto choice = recver.sampleBaseChoiceBits(prng0);
				choice.resize(sender.baseCount().mBaseOtCount);
				std::vector<std::array<block, 2>> sendBase(sender.baseCount().mBaseOtCount);
				std::vector<block> recvBase(recver.baseCount().mBaseOtCount);

				if (noise == SdNoiseDistribution::Stationary)
				{
					BitVector baseC(recver.baseCount().mBaseVoleCount);
					std::vector<block> baseB(sender.baseCount().mBaseVoleCount);
					std::vector<block> baseA(recver.baseCount().mBaseVoleCount);

					sender.setBaseCors(sendBase, baseB, delta);
					recver.setBaseCors(recvBase, choice, baseA, baseC);
				}
				else
				{
					sender.setBaseCors(sendBase, {}, delta);
					recver.setBaseCors(recvBase, choice, {}, {});
				}

				auto p0 = sender.silentSendInplace(delta, n, prng0, sock[0]);
				auto p1 = recver.silentReceiveInplace(n, prng1, sock[1], ChoiceBitPacking::True);

				if (cmd.isSet("mt"))
				{
					sock[0].setExecutor(pool0);
					sock[1].setExecutor(pool1);
					rTimer.setTimePoint("r start mt");
					coproto::sync_wait(macoro::when_all_ready(
						std::move(p0) | macoro::start_on(pool0),
						std::move(p1) | macoro::start_on(pool1)));
				}
				else
				{
					rTimer.setTimePoint("r start");
					coproto::sync_wait(macoro::when_all_ready(
						std::move(p0),
						std::move(p1)));

				}
				rTimer.setTimePoint("r done");

			}
			auto e = rTimer.setTimePoint("end");
			sTimer.setTimePoint("end");

			if (cmd.isSet("quiet") == false)
			{

				auto time = std::chrono::duration_cast<std::chrono::milliseconds>(e - s).count();
				auto avgTime = time / double(trials);
				auto timePer512 = avgTime / n * 512;
				std::cout << "OT n:" << n << ", " <<
					avgTime << "ms/batch, " << timePer512 << "ms/512ot" << std::endl;

				std::cout << sTimer << std::endl;
				std::cout << rTimer << std::endl;

				std::cout << sock[0].bytesReceived() / trials << " " << sock[1].bytesReceived() / trials << " bytes per " << std::endl;
			}
		}
		catch (std::exception& e)
		{
			std::cout << e.what() << std::endl;
		}
#else
		std::cout << "ENABLE_SILENTOT = false" << std::endl;
#endif
	}

	inline void VoleBench2(const CLP& cmd)
	{
#ifdef ENABLE_SILENT_VOLE
		try
		{

			SilentVoleSender<block, block, CoeffCtxGF128> sender;
			SilentVoleReceiver<block, block, CoeffCtxGF128> recver;

			u64 trials = cmd.getOr("t", 10);

			u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 20));
			MultType multType = (MultType)cmd.getOr("m", (int)SilentVoleSender<block, block, CoeffCtxGF128>::DefaultCode);

			auto noise = (SdNoiseDistribution)cmd.getOr("noise", (int)SdNoiseDistribution::Regular);
			auto mal = (SilentSecType)cmd.getOr("mal", (int)SilentSecType::SemiHonest);
			std::cout << n << " " << multType << " " << noise << " " << mal << std::endl;

			std::vector<std::array<block, 2>> baseSend(128);
			std::vector<block> baseRecv(128);
			BitVector baseChoice(128);
			PRNG prng(CCBlock);
			baseChoice.randomize(prng);
			for (u64 i = 0; i < 128; ++i)
			{
				baseSend[i] = prng.get();
				baseRecv[i] = baseSend[i][baseChoice[i]];
			}

			sender.configure(n, mal, multType, SilentBaseType::BaseExtend, noise, 128, {});
			recver.configure(n, mal, multType, SilentBaseType::BaseExtend, noise, 128, {});

#ifdef ENABLE_SOFTSPOKEN_OT
			sender.mOtExtRecver.emplace();
			sender.mOtExtSender.emplace();
			recver.mOtExtRecver.emplace();
			recver.mOtExtSender.emplace();
			sender.mOtExtRecver->setBaseOts(baseSend);
			recver.mOtExtRecver->setBaseOts(baseSend);
			sender.mOtExtSender->setBaseOts(baseRecv, baseChoice);
			recver.mOtExtSender->setBaseOts(baseRecv, baseChoice);
#endif // ENABLE_SOFTSPOKEN_OT

			PRNG prng0(ZeroBlock), prng1(ZeroBlock);
			block delta = prng0.get();

			auto sock = coproto::LocalAsyncSocket::makePair();

			Timer sTimer;
			Timer rTimer;
			sTimer.setTimePoint("start");
			rTimer.setTimePoint("start");

			macoro::thread_pool pool0, pool1;
			auto w0 = pool0.make_work();
			auto w1 = pool1.make_work();
			pool0.create_thread();
			pool1.create_thread();
			sock[0].setExecutor(pool0);
			sock[1].setExecutor(pool1);
			std::vector<u64> recved0, recved1;

			auto t0 = std::thread([&] {
				for (u64 t = 0; t < trials; ++t)
				{
					if (t && noise == SdNoiseDistribution::Stationary)
					{
						auto count = sender.baseCount();
						if (count.mBaseOtCount)
							throw RTE_LOC;

						auto voleCount = count.mBaseVoleCount;
						// use the previously expanded vole as the base
						span<block> baseB(sender.mB.subspan(0, voleCount));
						sender.setBaseCors({}, baseB);
					}

					auto p0 = sender.silentSendInplace(delta, n, prng0, sock[0]) | macoro::start_on(pool0);

					char c = 0;

					sTimer.setTimePoint("__");
					coproto::sync_wait(sock[0].send(std::move(c)));
					coproto::sync_wait(sock[0].recv(c));
					sTimer.setTimePoint("s start");
					coproto::sync_wait(p0);
					coproto::sync_wait(sock[0].send(std::move(c)));
					coproto::sync_wait(sock[0].recv(c));
					sTimer.setTimePoint("s done");

					recved0.push_back(sock[0].bytesReceived());
				}
				});


			for (u64 t = 0; t < trials; ++t)
			{

				if (t && noise == SdNoiseDistribution::Stationary)
				{
					auto count = recver.baseCount();
					if (count.mBaseOtCount)
						throw RTE_LOC;

					auto voleCount = count.mBaseVoleCount;
					// use the previously expanded vole as the base
					span<block> baseA(recver.mA.subspan(0, voleCount));
					span<block> baseC(recver.mC.subspan(0, voleCount));
					recver.setBaseCors({}, {}, baseA, baseC);
				}

				auto p1 = recver.silentReceiveInplace(n, prng1, sock[1]) | macoro::start_on(pool0);
				char c = 0;

				rTimer.setTimePoint("__");
				coproto::sync_wait(sock[1].send(std::move(c)));
				coproto::sync_wait(sock[1].recv(c));

				rTimer.setTimePoint("r start");
				coproto::sync_wait(p1);

				coproto::sync_wait(sock[1].send(std::move(c)));
				coproto::sync_wait(sock[1].recv(c));
				rTimer.setTimePoint("r done");

				recved1.push_back(sock[1].bytesReceived());

			}


			t0.join();
			std::cout << sTimer << std::endl;
			std::cout << rTimer << std::endl;
			u64 prev0 = 0, prev1 = 0;
			for (u64 i = 0; i < trials; ++i)
			{
				//if(recved0[i] < prev0 || recved1[i] < prev1)
				//{
				//	std::cout << "Error: " << i << " " << recved0[i] << " " << recved1[i] << std::endl;
				//	return;
				//}

				std::cout << "comm Trial " << i << ": "
					<< recved0[i] - prev0 << " "
					<< recved1[i] - prev1 << std::endl;
				prev0 = recved0[i];
				prev1 = recved1[i];
			}
			//std::cout << sock[0].bytesReceived() / trials << " " << sock[1].bytesReceived() / trials << " bytes per " << std::endl;

		}
		catch (std::exception& e)
		{
			std::cout << e.what() << std::endl;
		}
#else
		std::cout << "ENABLE_Silent_VOLE = false" << std::endl;
#endif
	}


	void AESBenchmark(const oc::CLP& cmd)
	{
		u64 n = roundUpTo(cmd.getOr("n", 1ull << cmd.getOr("nn", 20)), 8);
		u64 t = cmd.getOr("t", 10);
		using AES_ = AES;// details::AES<details::AESTypes::Portable>;

		auto unroll8 = [](AES_& aes, block* __restrict s)
			{
				block b[8];
				b[0] = AES_::firstFn(s[0], aes.mRoundKey[0]);
				b[1] = AES_::firstFn(s[1], aes.mRoundKey[0]);
				b[2] = AES_::firstFn(s[2], aes.mRoundKey[0]);
				b[3] = AES_::firstFn(s[3], aes.mRoundKey[0]);
				b[4] = AES_::firstFn(s[4], aes.mRoundKey[0]);
				b[5] = AES_::firstFn(s[5], aes.mRoundKey[0]);
				b[6] = AES_::firstFn(s[6], aes.mRoundKey[0]);
				b[7] = AES_::firstFn(s[7], aes.mRoundKey[0]);

				for (u64 i = 1; i < 9; ++i)
				{
					b[0] = AES_::roundFn(b[0], aes.mRoundKey[i]);
					b[1] = AES_::roundFn(b[1], aes.mRoundKey[i]);
					b[2] = AES_::roundFn(b[2], aes.mRoundKey[i]);
					b[3] = AES_::roundFn(b[3], aes.mRoundKey[i]);
					b[4] = AES_::roundFn(b[4], aes.mRoundKey[i]);
					b[5] = AES_::roundFn(b[5], aes.mRoundKey[i]);
					b[6] = AES_::roundFn(b[6], aes.mRoundKey[i]);
					b[7] = AES_::roundFn(b[7], aes.mRoundKey[i]);
				}


				b[0] = AES_::penultimateFn(b[0], aes.mRoundKey[9]);
				b[1] = AES_::penultimateFn(b[1], aes.mRoundKey[9]);
				b[2] = AES_::penultimateFn(b[2], aes.mRoundKey[9]);
				b[3] = AES_::penultimateFn(b[3], aes.mRoundKey[9]);
				b[4] = AES_::penultimateFn(b[4], aes.mRoundKey[9]);
				b[5] = AES_::penultimateFn(b[5], aes.mRoundKey[9]);
				b[6] = AES_::penultimateFn(b[6], aes.mRoundKey[9]);
				b[7] = AES_::penultimateFn(b[7], aes.mRoundKey[9]);
				s[0] = AES_::finalFn(b[0], aes.mRoundKey[10]);
				s[1] = AES_::finalFn(b[1], aes.mRoundKey[10]);
				s[2] = AES_::finalFn(b[2], aes.mRoundKey[10]);
				s[3] = AES_::finalFn(b[3], aes.mRoundKey[10]);
				s[4] = AES_::finalFn(b[4], aes.mRoundKey[10]);
				s[5] = AES_::finalFn(b[5], aes.mRoundKey[10]);
				s[6] = AES_::finalFn(b[6], aes.mRoundKey[10]);
				s[7] = AES_::finalFn(b[7], aes.mRoundKey[10]);

			};

		oc::AlignedUnVector<block> x(n);
		AES_ aes(block(42352345, 3245345234676534));
		Timer timer;
		timer.setTimePoint("begin");
		for (u64 tt = 0; tt < t; ++tt)
		{
			for (u64 i = 0; i < n; i += 8)
			{
				unroll8(aes, x.data() + i);
			}
			timer.setTimePoint("unroll");
		}

		for (u64 tt = 0; tt < t; ++tt)
		{
			for (u64 i = 0; i < n; i += 8)
			{
				aes.ecbEncBlocks<8>(x.data() + i, x.data() + i);
			}
			timer.setTimePoint("aes <>");
		}

		for (u64 tt = 0; tt < t; ++tt)
		{
			aes.ecbEncBlocks(x, x);
			timer.setTimePoint("aes ");
		}

		std::cout << timer << std::endl;

	}

	void RegularDpfBenchmark(const oc::CLP& cmd)
	{
#ifdef ENABLE_REGULAR_DPF
		PRNG prng(block(231234, 321312));
		u64 trials = cmd.getOr("t", 100);
		u64 domain = 1ull << cmd.getOr("d", 10);
		u64 numPoints = cmd.getOr("p", 64);
		std::vector<u64> points0(numPoints);
		std::vector<u64> points1(numPoints);
		std::vector<block> values0(numPoints);
		std::vector<block> values1(numPoints);
		for (u64 i = 0; i < numPoints; ++i)
		{
			points1[i] = prng.get<u64>();
			points0[i] = (prng.get<u64>() % domain) ^ points1[i];
			values0[i] = prng.get();
			values1[i] = prng.get();
		}


		auto sock = coproto::LocalAsyncSocket::makePair();

		Timer timer;

		std::array<oc::RegularDpf<block>, 2> dpf;
		dpf[0].init(0, domain, numPoints);
		dpf[1].init(1, domain, numPoints);

		auto baseCount = dpf[0].baseOtCount();

		std::array<std::vector<block>, 2> baseRecv;
		std::array<std::vector<std::array<block, 2>>, 2> baseSend;
		std::array<BitVector, 2> baseChoice;
		baseRecv[0].resize(baseCount);
		baseRecv[1].resize(baseCount);
		baseSend[0].resize(baseCount);
		baseSend[1].resize(baseCount);
		baseChoice[0].resize(baseCount);
		baseChoice[1].resize(baseCount);
		baseChoice[0].randomize(prng);
		baseChoice[1].randomize(prng);
		for (u64 i = 0; i < baseCount; ++i)
		{
			baseSend[0][i] = prng.get();
			baseSend[1][i] = prng.get();
			baseRecv[0][i] = baseSend[1][i][baseChoice[0][i]];
			baseRecv[1][i] = baseSend[0][i][baseChoice[1][i]];
		}
		dpf[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
		dpf[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);

		std::array<Matrix<block>, 2> output;
		output[0].resize(numPoints, domain);
		output[1].resize(numPoints, domain);

		for (u64 tt = 0; tt < trials; ++tt)
		{

			timer.setTimePoint("start");
			macoro::sync_wait(macoro::when_all_ready(
				dpf[0].expand(points0, values0, prng, sock[0], [&](auto k, auto i, auto v, auto t) { output[0](k, i) = v; }),
				dpf[1].expand(points1, values1, prng, sock[1], [&](auto k, auto i, auto v, auto t) { output[1](k, i) = v; })
			));
			timer.setTimePoint("finish");

			dpf[0].init(0, domain, numPoints);
			dpf[1].init(1, domain, numPoints);
			dpf[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
			dpf[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);
		}

		if (cmd.isSet("v"))
			std::cout << timer << std::endl;
#else
		std::cout << "ENABLE_REGULAR_DPF = false" << std::endl;
#endif
	}


	void TernaryDpfBenchmark(const oc::CLP& cmd)
	{
#ifdef ENABLE_TERNARY_DPF
		using F = block;
		using Ctx = CoeffCtxGF2;
		Timer timer;

		PRNG prng(block(231234, 321312));
		u64 depth = cmd.getOr("depth", 3);
		u64 domain = ipow(3, depth) - 3;
		u64 numPoints = cmd.getOr("numPoints", 1000);
		u64 trials = cmd.getOr("trials", 1);

		std::vector<F3x32> points0(numPoints);
		std::vector<F3x32> points1(numPoints);
		std::vector<F3x32> points(numPoints);
		std::vector<F> values0(numPoints);
		std::vector<F> values1(numPoints);
		//Ctx ctx;
		for (u64 i = 0; i < numPoints; ++i)
		{
			points[i] = F3x32(prng.get<u64>() % domain);
			points1[i] = F3x32(prng.get<u64>() % domain);
			points0[i] = points[i] - points1[i];
			//std::cout << points[i] << " = " << points0[i] <<" + "<< points1[i] << std::endl;
			values0[i] = prng.get();
			values1[i] = prng.get();
			//ctx.minus(points0[i], points[i], points1[i];)
		}


		for (u64 i = 0; i < trials; ++i)
		{

			std::array<oc::TernaryDpf<F, Ctx>, 2> dpf;
			dpf[0].init(0, domain, numPoints);
			dpf[1].init(1, domain, numPoints);

			auto baseCount = dpf[0].baseOtCount();

			std::array<std::vector<block>, 2> baseRecv;
			std::array<std::vector<std::array<block, 2>>, 2> baseSend;
			std::array<BitVector, 2> baseChoice;
			baseRecv[0].resize(baseCount);
			baseRecv[1].resize(baseCount);
			baseSend[0].resize(baseCount);
			baseSend[1].resize(baseCount);
			baseChoice[0].resize(baseCount);
			baseChoice[1].resize(baseCount);
			baseChoice[0].randomize(prng);
			baseChoice[1].randomize(prng);
			for (u64 i = 0; i < baseCount; ++i)
			{
				baseSend[0][i] = prng.get();
				baseSend[1][i] = prng.get();
				baseRecv[0][i] = baseSend[1][i][baseChoice[0][i]];
				baseRecv[1][i] = baseSend[0][i][baseChoice[1][i]];
			}
			dpf[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
			dpf[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);

			std::array<Matrix<F>, 2> output;
			//std::array<Matrix<u8>, 2> tags;
			output[0].resize(domain, numPoints, AllocType::Uninitialized);
			output[1].resize(domain, numPoints, AllocType::Uninitialized);
			//		tags[0].resize(numPoints, domain, AllocType::Uninitialized);
			//		tags[1].resize(numPoints, domain, AllocType::Uninitialized);

			auto sock = coproto::LocalAsyncSocket::makePair();

			timer.setTimePoint("beign");
			auto out0 = output[0].data();
			auto out1 = output[1].data();

			macoro::sync_wait(macoro::when_all_ready(
				dpf[0].expand(points0, values0, [&](auto k, auto i, auto v) { *out0++ = v; }, prng, sock[0]),
				dpf[1].expand(points1, values1, [&](auto k, auto i, auto v) { *out1++ = v; }, prng, sock[1])
			));
			timer.setTimePoint("end");
		}

		std::cout << timer << std::endl;
#else
		std::cout << "ENABLE_TERNARY_DPF = false" << std::endl;
#endif

	}




	// This test evaluates the full PCG.Expand for both parties and
	// checks correctness of the resulting OLE correlation.
	void FoleageBenchmark(const CLP& cmd)
	{
#ifdef ENABLE_FOLEAGE

		auto logn = cmd.getOr("nn", 10);
		u64 n = ipow(3, logn);
		auto blocks = divCeil(n, 128);
		auto traceBlocks = divCeil(2 * n, 128);
		const bool trace = cmd.isSet("trace");
		//bool verbose = cmd.isSet("v");


		u64 trials = cmd.getOr("trials", 1);

		//PRNG prng(block(342342));
		PRNG prng0(block(2424523452345, 111124521521455324));
		PRNG prng1(block(6474567454546, 567546754674345444));
		Timer timer;

		macoro::thread_pool::work work;
		macoro::thread_pool pool(2, work);
		auto sock = coproto::LocalAsyncSocket::makePair();
		sock[0].setExecutor(pool);
		sock[1].setExecutor(pool);
		double tps = 0;

		for (u64 ii = 0; ii < trials; ++ii)
		{

			std::array<FoleageTriple, 2> oles;
			if (cmd.hasValue("t"))
				oles[0].mT = oles[1].mT = cmd.get<u64>("t");
			if (cmd.hasValue("c"))
				oles[0].mC = oles[1].mC = cmd.get<u64>("c");

			const auto mode = trace ? FoleageMode::F2TraceOle : FoleageMode::F4Ole;
			oles[0].init(0, n, mode);
			oles[1].init(1, n, mode);

			if (cmd.isSet("mockBase"))
			{
				auto otCount0 = oles[0].baseOtCount();
				auto otCount1 = oles[1].baseOtCount();
				if (otCount0.mRecvCount != otCount1.mSendCount ||
					otCount0.mSendCount != otCount1.mRecvCount)
					throw RTE_LOC;
				std::array<std::vector<std::array<block, 2>>, 2> baseSend;
				baseSend[0].resize(otCount0.mSendCount);
				baseSend[1].resize(otCount1.mSendCount);
				std::array<std::vector<block>, 2> baseRecv;
				std::array<BitVector, 2> baseChoice;

				for (u64 i = 0; i < 2; ++i)
				{
					prng0.get(baseSend[i].data(), baseSend[i].size());
					baseRecv[1 ^ i].resize(baseSend[i].size());
					baseChoice[1 ^ i].resize(baseSend[i].size());
					baseChoice[1 ^ i].randomize(prng0);
					for (u64 j = 0; j < baseSend[i].size(); ++j)
					{
						baseRecv[1 ^ i][j] = baseSend[i][j][baseChoice[1 ^ i][j]];
					}
				}

				oles[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
				oles[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);
			}

			std::vector<block>
				Av0(trace ? traceBlocks : blocks),
				Av1(trace ? traceBlocks : blocks),
				Bv0(trace ? 0 : blocks),
				Bv1(trace ? 0 : blocks),
				Cv0(trace ? traceBlocks : blocks),
				Cv1(trace ? traceBlocks : blocks);

			oles[0].setTimer(timer);
			auto b = timer.setTimePoint("start");

			auto r = trace ?
				macoro::sync_wait(macoro::when_all_ready(
					oles[0].expand(Av0, Cv0, prng0, sock[0]) | macoro::start_on(pool),
					oles[1].expand(Av1, Cv1, prng1, sock[1]) | macoro::start_on(pool))) :
				macoro::sync_wait(macoro::when_all_ready(
					oles[0].expand(Av0, Bv0, Cv0, prng0, sock[0]) | macoro::start_on(pool),
					oles[1].expand(Av1, Bv1, Cv1, prng1, sock[1]) | macoro::start_on(pool)));
			auto e = timer.setTimePoint("end");
			const auto correlationCount = trace ? 2 * n : n;
			tps = double(correlationCount) /
				(std::chrono::duration_cast<std::chrono::milliseconds>(e - b).count() / 1000.0);
			std::get<0>(r).result();
			std::get<1>(r).result();

		}
		work = {};
		std::cout << (trace ? "foleage trace OLE" : "foleage triple")
			<< " n=" << n << ", log2=" << log2ceil(n)
			<< (trace ? " binary OLEs/sec = " : " triples/sec = ") << u64(tps)
			<< "\n Time taken: \n" << timer << std::endl;
#else
		std::cout << "ENABLE_FOLEAGE = false" << std::endl;
#endif
	}



	void SilentOtTripleBenchmark(const CLP& cmd)
	{
#ifdef ENABLE_SILENTOT

		auto logn = cmd.getOr("nn", 10);
		u64 n = 1ull << logn;
		auto blocks = divCeil(n, 128);


		u64 trials = cmd.getOr("trials", 1);

		//PRNG prng(block(342342));
		PRNG prng0(block(2424523452345, 111124521521455324));
		PRNG prng1(block(6474567454546, 567546754674345444));
		Timer timer;

		macoro::thread_pool::work work;
		macoro::thread_pool pool(2, work);
		auto sock = coproto::LocalAsyncSocket::makePair();
		sock[0].setExecutor(pool);
		sock[1].setExecutor(pool);

		double tps = 0;
		for (u64 ii = 0; ii < trials; ++ii)
		{

			std::array<SilentOtTriple, 2> oles;

			oles[0].init(0, n);
			oles[1].init(1, n);

			if (cmd.hasValue("mult"))
				oles[0].mLpnMultType = oles[1].mLpnMultType = (MultType)cmd.get<u64>("mult");

			if (cmd.isSet("mockBase"))
			{
				auto otCount0 = oles[0].baseCount(prng0);
				auto otCount1 = oles[1].baseCount(prng0);
				std::array<std::vector<std::array<block, 2>>, 2> baseSend;
				baseSend[0].resize(otCount0.mSendCount);
				baseSend[1].resize(otCount1.mSendCount);
				std::array<std::vector<block>, 2> baseRecv;
				std::array<BitVector, 2> baseChoice
				{
					otCount0.mRecvChoice,
					otCount1.mRecvChoice
				};

				for (u64 i = 0; i < 2; ++i)
				{
					prng0.get(baseSend[i].data(), baseSend[i].size());
					baseRecv[1 ^ i].resize(baseSend[i].size());
					for (u64 j = 0; j < baseSend[i].size(); ++j)
					{
						baseRecv[1 ^ i][j] = baseSend[i][j][baseChoice[1 ^ i][j]];
					}
				}

				oles[0].setBaseOts(baseSend[0], baseRecv[0]);
				oles[1].setBaseOts(baseSend[1], baseRecv[1]);
			}

			std::vector<block>
				Av0(blocks),
				Av1(blocks),
				Bv0(blocks),
				Bv1(blocks),
				Cv0(blocks),
				Cv1(blocks);

			oles[0].setTimer(timer);

			auto b = timer.setTimePoint("start");
			auto r = macoro::sync_wait(macoro::when_all_ready(
				oles[0].expand(Av0, Bv0, Cv0, prng0, sock[0]) | macoro::start_on(pool),
				oles[1].expand(Av1, Bv1, Cv1, prng1, sock[1]) | macoro::start_on(pool)));
			auto e = timer.setTimePoint("end");
			tps = double(n) / (std::chrono::duration_cast<std::chrono::milliseconds>(e - b).count() / 1000.0);
			std::get<0>(r).result();
			std::get<1>(r).result();

		}
		work = {};
		std::cout << "SilentOTTriple n=" << n << ", log2=" << log2ceil(n)
			<< " triples/sec = " << u64(tps)
			<< "\n Time taken: \n" << timer << std::endl;
#else
		std::cout << "ENABLE_FOLEAGE = false" << std::endl;
#endif
	}


#if defined(ENABLE_SPARSE_DPF)
	template<typename F, typename CoeffCtx>
	void RevCuckoo_bench_impl(const oc::CLP& cmd)
	{
		// Initialize parameters
		PRNG prng(block(231234, 321312));
		u64 domain = cmd.getOr("domain", 1ull << cmd.getOr("dd", 12)); // Domain size
		u64 numPoints = cmd.getOr("numPoints", 16); // Number of points
		u64 numSets = cmd.getOr("numSets", 16 * 4); // Number of sets
		u64 numPartitions = cmd.getOr("numPartitions", 2); // Number of partitions
		u64 linearSecParam = cmd.getOr("linearSecParam", 40); // Security parameter
		u64 cuckooSecParam = cmd.getOr("cuckooSecParam", 2); // Cuckoo security parameter
		u64 iterations = cmd.getOr("iters", 3); // Number of different value sets to test
		bool print = cmd.isSet("print"); // Print flag
		bool quiet = cmd.isSet("quiet");
		bool serialParties = cmd.isSet("serialParties");

		// Helper function to format bytes
		auto formatBytes = [](u64 bytes) {
			if (bytes < 1024)
				return std::format("{} B", bytes);
			else if (bytes < 1024 * 1024)
				return std::format("{:.2f} KB", bytes / 1024.0);
			else if (bytes < 1024 * 1024 * 1024)
				return std::format("{:.2f} MB", bytes / (1024.0 * 1024.0));
			else
				return std::format("{:.2f} GB", bytes / (1024.0 * 1024.0 * 1024.0));
			};

		// Helper function to format throughput
		auto formatThroughput = [](u64 operations, double timeMs) {
			if (timeMs <= 0) return std::string("N/A");
			double ops_per_sec = (operations * 1000.0) / timeMs;
			if (ops_per_sec < 1000)
				return std::format("{:.2f} ops/s", ops_per_sec);
			else if (ops_per_sec < 1000000)
				return std::format("{:.2f} K ops/s", ops_per_sec / 1000.0);
			else if (ops_per_sec < 1000000000)
				return std::format("{:.2f} M ops/s", ops_per_sec / 1000000.0);
			else
				return std::format("{:.2f} G ops/s", ops_per_sec / 1000000000.0);
			};

		if (!quiet) {
			std::cout << "=== RevCuckoo DMPF Benchmark ===" << std::endl;
			std::cout << "Field type: " << (std::is_same_v<F, block> ? "block (GF128)" : "u64 (integer)") << std::endl;
			std::cout << "Parameters:" << std::endl;
			std::cout << "  Domain size: " << domain << " (2^" << log2ceil(domain) << ")" << std::endl;
			std::cout << "  Number of points per set: " << numPoints << std::endl;
			std::cout << "  Number of sets: " << numSets << std::endl;
			std::cout << "  Total points: " << (numPoints * numSets) << std::endl;
			std::cout << "  Number of partitions: " << numPartitions << std::endl;
			std::cout << "  Linear security parameter: " << linearSecParam << std::endl;
			std::cout << "  Cuckoo security parameter: " << cuckooSecParam << std::endl;
			std::cout << "  Party scheduling: " << (serialParties ? "serial" : "parallel") << std::endl;
			std::cout << "  Expansion iterations: " << iterations << std::endl;
			std::cout << std::endl;
		}

		Timer timer[2];

		// Generate input points (fixed for all iterations)
		Matrix<u64> points0(numSets, numPoints);
		Matrix<u64> points1(numSets, numPoints);
		Matrix<u64> actualPoints(numSets, numPoints);
		for (u64 i = 0; i < points1.size(); ++i)
		{
			points1(i) = prng.get<u64>();
			points0(i) = (prng.get<u64>() % domain) ^ points1(i);
			actualPoints(i) = points0(i) ^ points1(i);
		}

		// Initialize RevCuckooDmpf instances
		std::array<RevCuckooDmpf<F>, 2> dpf;
		dpf[0].init(0, numPoints, numSets, domain, numPartitions, cuckooSecParam, linearSecParam);
		dpf[1].init(1, numPoints, numSets, domain, numPartitions, cuckooSecParam, linearSecParam);
		dpf[0].mPrint = print;
		dpf[1].mPrint = print;
		dpf[0].setTimer(timer[0]);
		dpf[1].setTimer(timer[1]);

		if (cmd.hasValue("print"))
		{
			dpf[0].mPrintIndex = cmd.getOr("print", 0);
			dpf[1].mPrintIndex = cmd.getOr("print", 0);
		}

		// Setup base OTs
		auto baseCount0 = dpf[0].baseOtCount();
		auto baseCount1 = dpf[1].baseOtCount();
		if (baseCount0.mSendCount != baseCount1.mRecvCount)
			throw RTE_LOC;
		if (baseCount1.mSendCount != baseCount0.mRecvCount)
			throw RTE_LOC;

		if (!quiet) {
			std::cout << "Base OT requirements:" << std::endl;
			std::cout << "  Party 0 - Send: " << baseCount0.mSendCount << ", Recv: " << baseCount0.mRecvCount << std::endl;
			std::cout << "  Party 1 - Send: " << baseCount1.mSendCount << ", Recv: " << baseCount1.mRecvCount << std::endl;
			std::cout << "  Total base OTs: " << (baseCount0.mSendCount + baseCount0.mRecvCount) << std::endl;
			std::cout << std::endl;
		}

		std::array<std::vector<block>, 2> baseRecv;
		std::array<std::vector<std::array<block, 2>>, 2> baseSend;
		std::array<BitVector, 2> baseChoice;
		baseRecv[0].resize(baseCount0.mRecvCount);
		baseRecv[1].resize(baseCount1.mRecvCount);
		baseSend[0].resize(baseCount0.mSendCount);
		baseSend[1].resize(baseCount1.mSendCount);
		baseChoice[0].resize(baseCount0.mRecvCount);
		baseChoice[1].resize(baseCount1.mRecvCount);
		baseChoice[0].randomize(prng);
		baseChoice[1].randomize(prng);
		for (u64 i = 0; i < baseCount0.mRecvCount; ++i)
		{
			baseSend[1][i] = prng.get();
			baseRecv[0][i] = baseSend[1][i][baseChoice[0][i]];
		}
		for (u64 i = 0; i < baseCount1.mRecvCount; ++i)
		{
			baseSend[0][i] = prng.get();
			baseRecv[1][i] = baseSend[0][i][baseChoice[1][i]];
		}
		dpf[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
		dpf[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);

		// Create sockets for communication
		auto sock = coproto::LocalAsyncSocket::makePair();

		std::array<macoro::thread_pool, 2> threadPools;
		sock[0].setExecutor(threadPools[0]);
		sock[1].setExecutor(threadPools[1]);
		auto work0 = threadPools[0].make_work();
		auto work1 = threadPools[1].make_work();
		threadPools[0].create_thread();
		threadPools[1].create_thread();

		// Track communication for point setup phase
		auto setupStartBytes0 = sock[0].bytesReceived();
		auto setupStartBytes1 = sock[1].bytesReceived();
		auto setupStartTime = std::chrono::high_resolution_clock::now();

		if (serialParties)
		{
			auto r = macoro::sync_wait(macoro::when_all_ready(
				dpf[0].setPoints(points0, prng, sock[0]),
				dpf[1].setPoints(points1, prng, sock[1])
			));
			std::get<0>(r).result();
			std::get<1>(r).result();
		}
		else
		{
			auto r = macoro::sync_wait(macoro::when_all_ready(
				dpf[0].setPoints(points0, prng, sock[0]) | macoro::start_on(threadPools[0]),
				dpf[1].setPoints(points1, prng, sock[1]) | macoro::start_on(threadPools[1])
			));
			std::get<0>(r).result();
			std::get<1>(r).result();
		}

		auto setupEndTime = std::chrono::high_resolution_clock::now();
		auto setupEndBytes0 = sock[0].bytesReceived();
		auto setupEndBytes1 = sock[1].bytesReceived();

		auto setupTimeMs = std::chrono::duration_cast<std::chrono::milliseconds>(setupEndTime - setupStartTime).count();
		auto setupBytes0 = setupEndBytes0 - setupStartBytes0;
		auto setupBytes1 = setupEndBytes1 - setupStartBytes1;
		auto totalSetupBytes = setupBytes0 + setupBytes1;

		if (!quiet) {
			std::cout << "Point Setup Phase Results:" << std::endl;
			std::cout << "  Time: " << setupTimeMs << " ms" << std::endl;
			std::cout << "  Communication - Party 0: " << formatBytes(setupBytes0) << std::endl;
			std::cout << "  Communication - Party 1: " << formatBytes(setupBytes1) << std::endl;
			std::cout << "  Total communication: " << formatBytes(totalSetupBytes) << std::endl;
			std::cout << "  Setup throughput: " << formatThroughput(numPoints * numSets, setupTimeMs) << std::endl;
			std::cout << "  Bytes per point: " << (totalSetupBytes / (numPoints * numSets)) << " B" << std::endl;
			std::cout << std::endl;
		}

		// Track expansion phase metrics
		std::vector<double> expansionTimes;
		std::vector<u64> expansionBytes0, expansionBytes1;
		u64 totalExpansionOps = 0;

		// Phase 2: Multiple value expansions (called multiple times)
		for (u64 iteration = 0; iteration < iterations; ++iteration)
		{
			if (print)
			{
				std::cout << "Iteration " << iteration << " of " << iterations << std::endl;
			}

			// Generate different values for each iteration
			std::vector<F> values0(numPoints * numSets);
			std::vector<F> values1(numPoints * numSets);
			for (u64 i = 0; i < values1.size(); ++i)
			{
				values0[i] = prng.get();
				values1[i] = prng.get();
			}

			// Prepare output matrices for this iteration
			std::array<Matrix<F>, 2> output;
			output[0].resize(numSets, domain);
			output[1].resize(numSets, domain);

			// Track communication for this expansion
			auto expStartBytes0 = sock[0].bytesReceived();
			auto expStartBytes1 = sock[1].bytesReceived();
			auto expStartTime = std::chrono::high_resolution_clock::now();

			// Expand values using the cached point setup
			if (serialParties)
			{
				auto r = macoro::sync_wait(macoro::when_all_ready(
					dpf[0].expand(values0, prng, sock[0], [&](auto j, auto i, auto v) { output[0](j, i) = v; }),
					dpf[1].expand(values1, prng, sock[1], [&](auto j, auto i, auto v) { output[1](j, i) = v; })
				));
				std::get<0>(r).result();
				std::get<1>(r).result();
			}
			else
			{
				auto r = macoro::sync_wait(macoro::when_all_ready(
					dpf[0].expand(values0, prng, sock[0], [&](auto j, auto i, auto v) { output[0](j, i) = v; }) | macoro::start_on(threadPools[0]),
					dpf[1].expand(values1, prng, sock[1], [&](auto j, auto i, auto v) { output[1](j, i) = v; }) | macoro::start_on(threadPools[1])
				));
				std::get<0>(r).result();
				std::get<1>(r).result();
			}

			auto expEndTime = std::chrono::high_resolution_clock::now();
			auto expEndBytes0 = sock[0].bytesReceived();
			auto expEndBytes1 = sock[1].bytesReceived();

			auto expTimeMs = std::chrono::duration_cast<std::chrono::milliseconds>(expEndTime - expStartTime).count();
			auto expBytes0 = expEndBytes0 - expStartBytes0;
			auto expBytes1 = expEndBytes1 - expStartBytes1;

			expansionTimes.push_back(expTimeMs);
			expansionBytes0.push_back(expBytes0);
			expansionBytes1.push_back(expBytes1);
			totalExpansionOps += numSets * domain; // Each expansion produces numSets x domain outputs

			if (!quiet && print) {
				std::cout << "  Expansion " << iteration << " time: " << expTimeMs << " ms" << std::endl;
				std::cout << "  Communication: " << formatBytes(expBytes0 + expBytes1) << std::endl;
			}
		}

		// Calculate expansion statistics
		double avgExpansionTime = 0;
		u64 totalExpansionBytes = 0;
		for (size_t i = 0; i < expansionTimes.size(); ++i) {
			avgExpansionTime += expansionTimes[i];
			totalExpansionBytes += expansionBytes0[i] + expansionBytes1[i];
		}
		avgExpansionTime /= iterations;
		double avgExpansionBytes = totalExpansionBytes / double(iterations);

		// Calculate memory usage estimates
		u64 pointsMemory = numPoints * numSets * 8; // 8 bytes per u64 point
		u64 valuesMemory = numPoints * numSets * sizeof(F);
		u64 outputMemory = numSets * domain * sizeof(F);
		u64 totalMemory = pointsMemory + valuesMemory + outputMemory * 2; // times 2 for both parties

		if (!quiet) {
			std::cout << "Value Expansion Phase Results:" << std::endl;
			std::cout << "  Total iterations: " << iterations << std::endl;
			std::cout << "  Average expansion time: " << std::format("{:.2f}", avgExpansionTime) << " ms" << std::endl;
			std::cout << "  Average expansion communication: " << formatBytes(u64(avgExpansionBytes)) << std::endl;
			std::cout << "  Total expansion operations: " << totalExpansionOps << std::endl;
			std::cout << "  Expansion throughput: " << formatThroughput(totalExpansionOps, avgExpansionTime * iterations) << std::endl;
			std::cout << "  Operations per ms: " << std::format("{:.2f}", totalExpansionOps / (avgExpansionTime * iterations)) << std::endl;
			std::cout << std::endl;

			std::cout << "Overall Performance Summary:" << std::endl;
			std::cout << "  Total time (setup + expansions): " << std::format("{:.2f}", setupTimeMs + avgExpansionTime * iterations) << " ms" << std::endl;
			std::cout << "  Total communication: " << formatBytes(totalSetupBytes + totalExpansionBytes) << std::endl;
			std::cout << "  Communication breakdown:" << std::endl;
			std::cout << "    Setup: " << formatBytes(totalSetupBytes) << std::format(" ({:.1f}%)", 100.0 * totalSetupBytes / (totalSetupBytes + totalExpansionBytes)) << std::endl;
			std::cout << "    Expansions: " << formatBytes(totalExpansionBytes) << std::format(" ({:.1f}%)", 100.0 * totalExpansionBytes / (totalSetupBytes + totalExpansionBytes)) << std::endl;
			std::cout << std::endl;

			std::cout << "Memory Usage Estimates:" << std::endl;
			std::cout << "  Input points: " << formatBytes(pointsMemory) << std::endl;
			std::cout << "  Input values: " << formatBytes(valuesMemory) << std::endl;
			std::cout << "  Output matrices (per party): " << formatBytes(outputMemory) << std::endl;
			std::cout << "  Total estimated memory: " << formatBytes(totalMemory) << std::endl;
			std::cout << std::endl;

			std::cout << "Performance Metrics:" << std::endl;
			std::cout << "  Points processed per second: " << formatThroughput(numPoints * numSets, setupTimeMs) << std::endl;
			std::cout << "  Domain evaluations per second: " << formatThroughput(totalExpansionOps, avgExpansionTime * iterations) << std::endl;
			std::cout << "  Amortized bytes per point: " << std::format("{:.2f}", totalSetupBytes / double(numPoints * numSets)) << " B" << std::endl;
			std::cout << "  Amortized bytes per evaluation: " << std::format("{:.6f}", totalExpansionBytes / double(totalExpansionOps)) << " B" << std::endl;
			std::cout << "  Compression ratio: " << std::format("{:.2f}x", (double(outputMemory * 2) / avgExpansionBytes)) << std::endl;
			std::cout << std::endl;
		}

		for (u64 i = 0; i < 2; ++i)
		{
			if (!quiet) {
				std::cout << "Party " << i << " detailed timing:" << std::endl;
			}
			std::cout << timer[i] << std::endl;
		}

		// Print final summary line for easy parsing
		if (!quiet) {
			std::cout << "SUMMARY: RevCuckoo DMPF - Domain: 2^" << log2ceil(domain)
				<< ", Points: " << (numPoints * numSets)
				<< ", Time: " << std::format("{:.2f}", setupTimeMs + avgExpansionTime * iterations) << "ms"
				<< ", Communication: " << formatBytes(totalSetupBytes + totalExpansionBytes)
				<< ", Throughput: " << formatThroughput(totalExpansionOps, avgExpansionTime * iterations)
				<< std::endl;
		}
	}

	void RevCuckooBench(const oc::CLP& cmd)
	{
		if (cmd.isSet("block"))
			RevCuckoo_bench_impl<block, CoeffCtxGF128>(cmd);
		else
			RevCuckoo_bench_impl<u64, CoeffCtxInteger>(cmd);
	}
#else
	void RevCuckooBench(const oc::CLP& cmd)
	{
		std::cout << "RevCuckooBench requires ENABLE_SPARSE_DPF." << std::endl;
	}
#endif





#if defined(ENABLE_REGULAR_DPF)
	template<typename F, typename CoeffCtx>
	void SumDmpf_bench_impl(const oc::CLP& cmd)
	{
		// Initialize parameters
		PRNG prng(block(231234, 321312));
		u64 domain = cmd.getOr("domain", 1ull << cmd.getOr("dd", 12)); // Domain size
		u64 numPoints = cmd.getOr("numPoints", 16); // Number of points
		u64 numSets = cmd.getOr("numSets", 16 * 4); // Number of sets
		u64 iterations = cmd.getOr("iters", 3); // Number of different value sets to test
		bool print = cmd.isSet("print"); // Print flag

		Timer timer[2];

		// Generate input points (fixed for all iterations)
		Matrix<u64> points0(numSets, numPoints);
		Matrix<u64> points1(numSets, numPoints);
		Matrix<u64> actualPoints(numSets, numPoints);
		for (u64 i = 0; i < points1.size(); ++i)
		{
			points1(i) = prng.get<u64>();
			points0(i) = (prng.get<u64>() % domain) ^ points1(i);
			actualPoints(i) = points0(i) ^ points1(i);
		}

		//auto ctx = CoeffCtx{};

		// Initialize RevCuckooDmpf instances
		std::array<SumDmpf<F>, 2> dpf;
		dpf[0].init(0, domain, numPoints, numSets);
		dpf[1].init(1, domain, numPoints, numSets);
		//dpf[0].mPrint = print;
		//dpf[1].mPrint = print;
		//dpf[0].setTimer(timer[0]);
		//dpf[1].setTimer(timer[1]);


		dpf[0].init(0, domain, numPoints, numSets);
		dpf[1].init(1, domain, numPoints, numSets);

		auto baseCount0 = dpf[0].baseOtCount();
		auto baseCount1 = dpf[1].baseOtCount();

		std::array<std::vector<block>, 2> baseRecv;
		std::array<std::vector<std::array<block, 2>>, 2> baseSend;
		std::array<BitVector, 2> baseChoice;
		baseRecv[0].resize(baseCount0.mRecvCount);
		baseRecv[1].resize(baseCount1.mRecvCount);
		baseSend[0].resize(baseCount0.mSendCount);
		baseSend[1].resize(baseCount1.mSendCount);
		baseChoice[0].resize(baseCount0.mRecvCount);
		baseChoice[1].resize(baseCount1.mRecvCount);
		baseChoice[0].randomize(prng);
		baseChoice[1].randomize(prng);
		if (baseCount0.mRecvCount != baseCount1.mRecvCount)
			throw RTE_LOC;
		for (u64 i = 0; i < baseCount0.mRecvCount; ++i)
		{
			baseSend[0][i] = prng.get();
			baseSend[1][i] = prng.get();
			baseRecv[0][i] = baseSend[1][i][baseChoice[0][i]];
			baseRecv[1][i] = baseSend[0][i][baseChoice[1][i]];
		}
		dpf[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
		dpf[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);

		// Create sockets for communication
		auto sock = coproto::LocalAsyncSocket::makePair();

		std::array<macoro::thread_pool, 2> threadPools;
		sock[0].setExecutor(threadPools[0]);
		sock[1].setExecutor(threadPools[1]);
		auto work0 = threadPools[0].make_work();
		auto work1 = threadPools[1].make_work();
		threadPools[0].create_thread();
		threadPools[1].create_thread();

		// Generate different values for each iteration
		std::vector<F> values0(numPoints * numSets);
		std::vector<F> values1(numPoints * numSets);
		for (u64 i = 0; i < values1.size(); ++i)
		{
			values0[i] = prng.get();
			values1[i] = prng.get();
		}

		// Prepare output matrices for this iteration
		std::array<Matrix<F>, 2> output;
		output[0].resize(numSets, domain);
		output[1].resize(numSets, domain);

		timer->setTimePoint("begin");

		// Phase 2: Multiple value expansions (called multiple times)
		for (u64 iteration = 0; iteration < iterations; ++iteration)
		{
			if (print)
			{
				std::cout << "Iteration " << iteration << " of " << iterations << std::endl;
			}

			dpf[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
			dpf[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);

			macoro::sync_wait(macoro::when_all_ready(
				dpf[0].setPoints(points0, prng, sock[0]) | macoro::start_on(threadPools[0]),
				dpf[1].setPoints(points1, prng, sock[1]) | macoro::start_on(threadPools[1])
			));

			// Expand values using the cached point setup
			auto r = macoro::sync_wait(macoro::when_all_ready(
				dpf[0].expand(values0, prng, sock[0], [&](auto j, auto i, auto v) { output[0](j, i) = v; }) | macoro::start_on(threadPools[0]),
				dpf[1].expand(values1, prng, sock[1], [&](auto j, auto i, auto v) { output[1](j, i) = v; }) | macoro::start_on(threadPools[1])
			));
			std::get<0>(r).result();
			std::get<1>(r).result();

			timer->setTimePoint("done");
		}


		for (u64 i = 0; i < 2; ++i)
		{
			std::cout << "Dpf " << i << " time: \n" << timer[i] << std::endl;
		}
	}

	void SumDmpfBench(const oc::CLP& cmd)
	{
		if (cmd.isSet("block"))
			SumDmpf_bench_impl<block, CoeffCtxGF128>(cmd);
		else
			SumDmpf_bench_impl<u64, CoeffCtxInteger>(cmd);
	}
#else
	void SumDmpfBench(const oc::CLP& cmd)
	{
		std::cout << "SumDmpfBench requires ENABLE_REGULAR_DPF." << std::endl;
	}
#endif


	void NttBench(const oc::CLP& cmd)
	{
		using F = Goldilocks;
		u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 16));
		u64 t = cmd.getOr("t", 10);
		AlignedUnVector<F> a(n), w(n * 2);

		Timer timer;
		timer.setTimePoint("begin");
		auto psi = primRootOfUnity<F>(n * 2);
		timer.setTimePoint("primRootOfUnity");

		nttPrecomputeRootsOfUnity<F>(psi, w);
		timer.setTimePoint("nttPrecomputeRootsOfUnity");
		auto nw = getNegWrapRoots<F>(w, n);
		timer.setTimePoint("getNegWrapRoots");


		timer.setTimePoint("begin");
		if (cmd.isSet("batch") == false)
		{
			for (u64 tt = 0; tt < t; ++tt)
			{
				nttNegWrapCt<F, F>(a, nw);
				timer.setTimePoint("done");
			}
		}

		AlignedUnVector<FVec<F, 2>> aa(n);
		for (u64 tt = 0; tt < t; ++tt)
		{
			nttNegWrapCt<FVec<F, 2>, F>(aa, nw);
			timer.setTimePoint("batch");
		}




		if (!cmd.isSet("quiet"))
			std::cout << timer << std::endl;
	}



#ifdef ENABLE_RINGLPN
	namespace
	{

		template<typename F>
		void ringSetBase(std::array<RingLpnTriple<F>, 2>& oles)
		{
			PRNG prng0(block(12345, 67890));
			auto otCount0 = oles[0].baseCorCount();
			auto otCount1 = oles[1].baseCorCount();
			if (otCount0.mRecvOtCount != otCount1.mSendOtCount ||
				otCount0.mSendOtCount != otCount1.mRecvOtCount)
				throw RTE_LOC;
			std::array<std::vector<std::array<block, 2>>, 2> baseSend;
			baseSend[0].resize(otCount0.mSendOtCount);
			baseSend[1].resize(otCount1.mSendOtCount);
			std::array<std::vector<block>, 2> baseRecv, oleMult, oleAdd;
			std::array<BitVector, 2> baseChoice;

			for (u64 i = 0; i < 2; ++i)
			{
				prng0.get(baseSend[i].data(), baseSend[i].size());
				baseRecv[1 ^ i].resize(baseSend[i].size());
				baseChoice[1 ^ i].resize(baseSend[i].size());
				baseChoice[1 ^ i].randomize(prng0);
				for (u64 j = 0; j < baseSend[i].size(); ++j)
				{
					baseRecv[1 ^ i][j] = baseSend[i][j][baseChoice[1 ^ i][j]];
				}
			}

			std::array<std::vector<F>, 2> coeffs, tensor;
			coeffs[0].resize(otCount0.mCoeffCount);
			coeffs[1].resize(otCount1.mCoeffCount);
			tensor[0].resize(otCount0.mCoeffCount * otCount0.mCoeffCount);
			tensor[1].resize(otCount1.mCoeffCount * otCount1.mCoeffCount);
			for (u64 i = 0; i < coeffs[0].size(); ++i)
			{
				coeffs[0][i] = prng0.get();
				coeffs[1][i] = prng0.get();
			}
			for (u64 i = 0; i < coeffs[0].size(); ++i)
			{
				for (u64 j = 0; j < coeffs[0].size(); ++j)
				{
					auto idx = i * coeffs[0].size() + j;
					tensor[0][idx] = prng0.get();
					tensor[1][idx] = coeffs[0][i] * coeffs[1][j] - tensor[0][idx];

					//std::cout
					//	<< coeffs[0][i] << " * " << coeffs[1][j] << " = "
					//	<< tensor[0][idx] << " + " << tensor[1][idx]
					//	<< std::endl;

					if ((tensor[0][idx] + tensor[1][idx]) != (coeffs[0][i] * coeffs[1][j]))
						throw RTE_LOC;
				}
			}

			oleMult[0].resize(otCount0.mOleCount / 128);
			oleMult[1].resize(otCount0.mOleCount / 128);
			oleAdd[0].resize(otCount0.mOleCount / 128);
			oleAdd[1].resize(otCount0.mOleCount / 128);
			prng0.get(oleMult[0].data(), oleMult[0].size());
			prng0.get(oleMult[1].data(), oleMult[1].size());
			prng0.get(oleAdd[0].data(), oleAdd[0].size());
			for (u64 i = 0; i < oleAdd[1].size(); ++i)
				oleAdd[1][i] = (oleMult[1][i] & oleMult[0][i]) ^ oleAdd[0][i];

			oles[0].setBaseCors(baseSend[0], baseRecv[0], baseChoice[0], oleMult[0], oleAdd[0], coeffs[0], tensor[0]);
			oles[1].setBaseCors(baseSend[1], baseRecv[1], baseChoice[1], oleMult[1], oleAdd[1], coeffs[1], tensor[1]);
		}
	}
#endif

	template<typename F>
	void RingLpnBenchImpl(const CLP& cmd, std::string field, int extension)
	{

#ifdef ENABLE_RINGLPN

		auto logn = cmd.getOr("nn", 16);
		u64 n = 1ull << logn;
		bool quiet = cmd.isSet("quiet");
		auto mode = RingLpnTriple<F>::Mode::Ole;
		auto dpf = (typename RingLpnTriple<F>::DpfType)
			cmd.getOr("dmpf", (int)RingLpnTriple<F>::DpfType::RevCuckooDmpf);
		auto tensor = RingLpnTriple<F>::TensorBaseCorType::Precomputed;
		u64 trials = cmd.getOr("trials", 1);
		u64 exp = cmd.getOr("exp", 10);
		const u64 numPolys = cmd.getOr("c", 4);
		const u64 polyWeight = cmd.getOr("t", 16);
		auto securityParameter = cmd.getOr("sec", 128);


		auto sock = coproto::LocalAsyncSocket::makePair();
		std::vector<F>
			A(n), B(n),
			C0(n), C1(n);

		PRNG prng0(block(2424523452345, 111124521521455324));
		PRNG prng1(block(6474567454546, 567546754674345444));
		Timer timer;

		std::array<macoro::thread_pool, 2> threadPools;
		sock[0].setExecutor(threadPools[0]);
		sock[1].setExecutor(threadPools[1]);
		auto work0 = threadPools[0].make_work();
		auto work1 = threadPools[1].make_work();
		threadPools[0].create_thread();
		threadPools[1].create_thread();
		auto start = timer.setTimePoint("start");
		std::vector<u64> times;

		std::array<u64, 2> first{}, second{};
		for (u64 tt = 0; tt < trials; ++tt)
		{
			std::array<RingLpnTriple<F>, 2> oles;
			oles[0].mDebug = cmd.isSet("debug");
			oles[1].mDebug = oles[0].mDebug;
			oles[0].mNumPolys = oles[1].mNumPolys = numPolys;
			oles[0].mPolyWeight = oles[1].mPolyWeight = polyWeight;
			oles[0].init(0, n, mode, dpf, tensor, securityParameter);
			oles[1].init(1, n, mode, dpf, tensor, securityParameter);

			ringSetBase(oles);
			timer.setTimePoint("setBase");

			oles[0].setTimer(timer);


			for (u64 ee = 0; ee < exp; ++ee)
			{
				auto beginTime = timer.setTimePoint("begin");

				if (ee)
				{
					if (dpf == RingLpnTriple<F>::DpfType::RevCuckooDmpf)
					{

						auto count0 = oles[0].baseCorCount();
						//auto count1 = oles[1].baseCorCount();
						auto coeffs = count0.mCoeffCount;
						std::vector<F> coeff0(coeffs), coeff1(coeffs);
						for (auto& c : coeff0)
							c = prng0.get();
						for (auto& c : coeff1)
							c = prng1.get();
						std::vector<F> tensor0(coeffs * coeffs), tensor1(coeffs * coeffs);
						for (u64 i = 0; i < coeffs; ++i)
						{
							for (u64 j = 0; j < coeffs; ++j)
							{
								auto idx = i * coeffs + j;
								tensor0[idx] = prng0.get();
								tensor1[idx] = coeff0[i] * coeff1[j] - tensor0[idx];
							}
						}

						oles[0].setBaseCors({}, {}, {}, {}, {}, coeff0, tensor0);
						oles[1].setBaseCors({}, {}, {}, {}, {}, coeff1, tensor1);
					}
					else
					{
						ringSetBase(oles);
					}
					timer.setTimePoint("setBase**");
				}

				auto before0 = sock[0].bytesReceived();
				auto before1 = sock[1].bytesReceived();

				auto r = macoro::sync_wait(macoro::when_all_ready(
					oles[0].expand(A, C0, prng0, sock[0]) | macoro::start_on(threadPools[0]),
					oles[1].expand(B, C1, prng1, sock[1]) | macoro::start_on(threadPools[1])));
				std::get<0>(r).result();
				std::get<1>(r).result();

				auto endTime = timer.setTimePoint("done______");
				times.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(endTime - beginTime).count());

				auto after0 = sock[0].bytesReceived();
				auto after1 = sock[1].bytesReceived();

				if (ee == 0)
				{
					first[0] += after0;
					first[1] += after1;
				}
				else
				{

					second[0] += after0 - before0;
					second[1] += after1 - before1;
				}

			}
		}
		auto finish = timer.setTimePoint("finish");

		// median time
		std::sort(times.begin(), times.end());
		auto med = times[times.size() / 2];
		u64 medTps = double(n) * extension / (med / 1000.0);


		if (!quiet)
		{
			// sec
			auto totalTime = std::chrono::duration_cast<std::chrono::milliseconds>(finish - start).count() / 1000.0;
			auto tps = double(n) * extension * exp * trials / totalTime;
			std::cout << field << " Time taken: \n" << timer << std::endl;

			// compute the setup cost as the first expansion minus the average of the rest
			// this is not exact since it includes some of the expansion cost, but it's close enough.
			auto setup = times.size() > 1 ?
				times[0] - (std::accumulate(times.begin() + 1, times.end(), 0ull) / (times.size() - 1)) :
				times[0];

			std::locale comma_locale(std::locale(), new std::numpunct<char>);
			std::cout.imbue(std::locale("en_US.UTF-8")); // use U.S. formatting

			std::cout << "RingLpnTriple<" << field << "> n=" << n << ", log2=" << logn
				<< " c=" << numPolys << " t=" << polyWeight
				<< " sec=" << securityParameter
				<< " exp=" << exp
				<< " trials=" << trials
				<< " total/sec = " << u64(tps)
				<< " median time = " << medTps << " op/s "
				<< " total time = " << (u64)totalTime << " sec"
				<< std::endl;

			std::cout << "setup  " << first[0] / trials << " bytes, " << first[1] / trials << " bytes " << std::endl;
			if (exp > 1)
				std::cout << "expand " << second[0] / (exp - 1) / trials << " bytes, " << second[1] / (exp - 1) / trials << " bytes " << std::endl;
		}
#else
		throw UnitTestSkipped("ENABLE_RINGLPN not defined.");
#endif
	}


	void RingLpnBench(const CLP& cmd)
		try {

		bool gold = cmd.isSet("gold");
		bool goldx = cmd.isSet("goldx");
		bool f31 = cmd.isSet("f31");
		bool f31x = cmd.isSet("f31x");

		auto any = gold || goldx || f31 || f31x;
		auto none = !any;

		gold |= none;
		goldx |= none;
		f31 |= none;
		f31x |= none;


		if (gold)
			RingLpnBenchImpl<Goldilocks>(cmd, "goldilocks", 1);
		if (goldx)
			RingLpnBenchImpl<FVec<Goldilocks, 2>>(cmd, "goldilocks x2", 2);

		std::cout << std::endl;
		if (f31)
			RingLpnBenchImpl<Fp31>(cmd, "Fp31", 1);
		if (f31x)
			RingLpnBenchImpl<FVec<Fp31, 4>>(cmd, "Fp31 x4", 4);

	}
	catch (const std::exception& e)
	{
		std::cout << "RingLpnBench exception: " << e.what() << std::endl;
	}


#if defined(ENABLE_SPARSE_DPF)
	inline void WaterfallScatterPermuteBenchImpl(const CLP& cmd, const char* name)
	{
		using coproto::LocalAsyncSocket;

		const u64 columns = cmd.getOr<u64>("n", 64);
		const u64 sets = cmd.getOr<u64>("sets", 256);
		const u64 rows = cmd.getOr<u64>("rows", 16);
		const u64 recordBits = cmd.getOr<u64>("recordBits", 150);
		const u64 trials = cmd.getOr<u64>("trials", 5);
		if (columns == 0 || sets == 0 || rows == 0 || recordBits == 0 || trials == 0)
			throw std::invalid_argument("Waterfall scatter benchmark dimensions must be nonzero. " LOCATION);

		macoro::thread_pool pool0, pool1;
		auto work0 = pool0.make_work();
		auto work1 = pool1.make_work();
		pool0.create_thread();
		pool1.create_thread();

		std::vector<double> programTimes;
		std::vector<double> programWallEstimates;
		std::vector<double> onlineTimes;
		std::vector<u64> communication;
		programTimes.reserve(trials);
		programWallEstimates.reserve(trials);
		onlineTimes.reserve(trials);
		communication.reserve(trials);
		u64 recvOts = 0;
		u64 sendOts = 0;

		for (u64 trial = 0; trial < trials; ++trial)
		{
			PRNG prng(block(0x776174657266616cull ^ trial, 0x7363617474657221ull));
			std::array<SerialWaksmanPermute, 2> permutation;
			for (u64 party = 0; party < 2; ++party)
				permutation[party].init(party, columns, sets);

			const std::array counts{
				permutation[0].baseOtCount(),
				permutation[1].baseOtCount()
			};
			if (counts[0].mRecvCount != counts[1].mSendCount ||
				counts[1].mRecvCount != counts[0].mSendCount)
				throw RTE_LOC;
			recvOts = counts[0].mRecvCount;
			sendOts = counts[0].mSendCount;

			std::array<std::vector<std::array<block, 2>>, 2> send;
			std::array<std::vector<block>, 2> receive;
			std::array<BitVector, 2> choices;
			for (u64 party = 0; party < 2; ++party)
			{
				send[party].resize(counts[party].mSendCount);
				receive[party].resize(counts[party].mRecvCount);
				choices[party].resize(counts[party].mRecvCount);
				prng.get(send[party].data(), send[party].size());
				choices[party].randomize(prng);
			}
			for (u64 party = 0; party < 2; ++party)
				for (u64 i = 0; i < receive[party].size(); ++i)
					receive[party][i] = send[party ^ 1][i][choices[party][i]];
			for (u64 party = 0; party < 2; ++party)
				permutation[party].setBaseOts(send[party], receive[party], choices[party]);

			double programCpu = 0;
			double programWallEstimate = 0;
			{
				std::array<PRNG, 2> permutationPrng{
					PRNG(prng.get<block>()),
					PRNG(prng.get<block>())
				};
				for (u64 party = 0; party < 2; ++party)
				{
					const auto start = std::chrono::steady_clock::now();
					permutation[party].sample(permutationPrng[party]);
					const auto end = std::chrono::steady_clock::now();
					const auto elapsed = std::chrono::duration<double, std::milli>(end - start).count();
					programCpu += elapsed;
					programWallEstimate = std::max(programWallEstimate, elapsed);
				}
			}
			programTimes.push_back(programCpu);
			programWallEstimates.push_back(programWallEstimate);

			const auto placementBytes = divCeil(rows, 8);
			const auto recordBytes = divCeil(recordBits, 8);
			std::array<std::vector<Matrix<u8>>, 2> placement;
			std::array<std::vector<Matrix<u8>>, 2> records;
			for (u64 party = 0; party < 2; ++party)
			{
				placement[party].assign(sets, Matrix<u8>(columns, placementBytes));
				records[party].assign(sets, Matrix<u8>(columns, recordBytes));
				for (auto& batch : placement[party])
					prng.get(batch.data(), batch.size());
				for (auto& batch : records[party])
					prng.get(batch.data(), batch.size());
			}

			auto placementContext = DpfMult::BitMatrixCoeffCtx(rows);
			auto recordContext = DpfMult::BitMatrixCoeffCtx(recordBits);
			using View = DpfMult::BitMatrixCoeffCtx::View<u8>;
			std::array<std::vector<View>, 2> placementView;
			std::array<std::vector<View>, 2> recordView;
			for (u64 party = 0; party < 2; ++party)
			{
				placementView[party].reserve(sets);
				recordView[party].reserve(sets);
				for (u64 set = 0; set < sets; ++set)
				{
					placementView[party].emplace_back(placement[party][set]);
					recordView[party].emplace_back(records[party][set]);
				}
			}

			auto sockets = LocalAsyncSocket::makePair();
			sockets[0].setExecutor(pool0);
			sockets[1].setExecutor(pool1);
			const auto onlineStart = std::chrono::steady_clock::now();
			auto forward = macoro::sync_wait(macoro::when_all_ready(
				permutation[0].template applyMany<u8, View>(
					placementView[0], sockets[0], placementContext) | macoro::start_on(pool0),
				permutation[1].template applyMany<u8, View>(
					placementView[1], sockets[1], placementContext) | macoro::start_on(pool1)
			));
			std::get<0>(forward).result();
			std::get<1>(forward).result();
			auto inverse = macoro::sync_wait(macoro::when_all_ready(
				permutation[0].template applyManyInverse<u8, View>(
					recordView[0], sockets[0], recordContext) | macoro::start_on(pool0),
				permutation[1].template applyManyInverse<u8, View>(
					recordView[1], sockets[1], recordContext) | macoro::start_on(pool1)
			));
			std::get<0>(inverse).result();
			std::get<1>(inverse).result();
			const auto onlineEnd = std::chrono::steady_clock::now();
			onlineTimes.push_back(std::chrono::duration<double, std::milli>(
				onlineEnd - onlineStart).count());
			communication.push_back(sockets[0].bytesReceived() + sockets[1].bytesReceived());
		}

		auto median = [](auto values)
		{
			std::sort(values.begin(), values.end());
			return values[values.size() / 2];
		};
		std::cout << "Waterfall scatter permutation benchmark\n"
			<< "  mode: " << name << "\n"
			<< "  columns: " << columns << "\n"
			<< "  sets: " << sets << "\n"
			<< "  forward bits/column: " << rows << "\n"
			<< "  inverse bits/record: " << recordBits << "\n"
			<< "  trials: " << trials << "\n"
			<< "  base OTs per party (recv/send): " << recvOts << "/" << sendOts << "\n"
			<< "  median local programming CPU (both parties): " << std::format("{:.3f}", median(programTimes)) << " ms\n"
			<< "  median parallel programming wall estimate: " << std::format("{:.3f}", median(programWallEstimates)) << " ms\n"
			<< "  median online forward+inverse: " << std::format("{:.3f}", median(onlineTimes)) << " ms\n"
			<< "  median communication: " << median(communication) << " bytes\n";
	}

	inline void WaterfallScatterPermuteBench(const CLP& cmd)
	{
		WaterfallScatterPermuteBenchImpl(cmd, "serial private-control");
	}
#else
	inline void WaterfallScatterPermuteBench(const CLP& cmd)
	{
		std::cout << "WaterfallScatterPermuteBench requires ENABLE_SPARSE_DPF." << std::endl;
	}
#endif

#if defined(ENABLE_SPARSE_DPF)
	template<typename F, typename Context, u64 ValueBatch = 1>
	void WaterfallDmpfBenchImpl(const CLP& cmd)
	{
		const u64 profile = cmd.getOr("profile", 4);
		if (profile != 3 && profile != 4)
			throw std::invalid_argument("Waterfall profile must be 3 or 4. " LOCATION);
		const auto config = profile == 3
			? WaterfallConfig::compact3N()
			: WaterfallConfig::compact4N();
		// These concrete profiles were generated and validated for t = 16.
		// compact3N compensates for one fewer partition with larger tables and
		// bounded repair; it is not a generic profile for other point counts.
		const u64 defaultPoints = 16;
		const u64 numPoints = cmd.getOr("numPoints", defaultPoints);
		const u64 numSets = cmd.getOr("numSets", 16);
		const u64 domain = cmd.getOr("domain", 1ull << cmd.getOr("dd", 12));
		const u64 iterations = cmd.getOr("iters", 1);
		if (numPoints != 16 || numSets == 0 || iterations == 0)
			throw std::invalid_argument("Invalid Waterfall benchmark dimensions. " LOCATION);

		Context context;
		PRNG prng(block(0x574642454e4348ull, 0x20260807ull));
		Matrix<u64> pointShares[2]{
			Matrix<u64>(numSets, numPoints),
			Matrix<u64>(numSets, numPoints)
		};
		const auto indexBits = log2ceil(domain + 1);
		const auto shareMask = indexBits == 64 ? ~0ull : (1ull << indexBits) - 1;
		for (u64 i = 0; i < pointShares[0].size(); ++i)
		{
			const auto point = prng.get<u64>() % domain;
			pointShares[0](i) = prng.get<u64>() & shareMask;
			pointShares[1](i) = pointShares[0](i) ^ point;
		}

		std::array<WaterfallDmpf<F, Context>, 2> dmpf;
		std::array<Timer, 2> timers;
		for (u64 party = 0; party < 2; ++party)
		{
			dmpf[party].init(party, numPoints, numSets, domain, config);
			dmpf[party].mSparseDpf.enableProfile(cmd.isSet("details"));
			dmpf[party].setTimer(timers[party]);
		}
		const std::array counts{ dmpf[0].baseOtCount(), dmpf[1].baseOtCount() };
		if (counts[0].mRecvCount != counts[1].mSendCount ||
			counts[1].mRecvCount != counts[0].mSendCount)
			throw RTE_LOC;

		std::array<std::vector<std::array<block, 2>>, 2> send;
		std::array<std::vector<block>, 2> receive;
		std::array<BitVector, 2> choices;
		for (u64 party = 0; party < 2; ++party)
		{
			send[party].resize(counts[party].mSendCount);
			receive[party].resize(counts[party].mRecvCount);
			choices[party].resize(counts[party].mRecvCount);
			prng.get(send[party].data(), send[party].size());
			choices[party].randomize(prng);
		}
		for (u64 party = 0; party < 2; ++party)
			for (u64 i = 0; i < receive[party].size(); ++i)
				receive[party][i] = send[party ^ 1][i][choices[party][i]];
		for (u64 party = 0; party < 2; ++party)
			dmpf[party].setBaseOts(send[party], receive[party], choices[party]);

		std::array<PRNG, 2> partyPrng{
			PRNG(prng.get<block>()),
			PRNG(prng.get<block>())
		};
		auto sockets = coproto::LocalAsyncSocket::makePair();
		const auto setupBytesBegin = sockets[0].bytesReceived() + sockets[1].bytesReceived();
		const auto setupBegin = std::chrono::steady_clock::now();
		auto setup = macoro::sync_wait(macoro::when_all_ready(
			dmpf[0].setPoints(pointShares[0], partyPrng[0], sockets[0]),
			dmpf[1].setPoints(pointShares[1], partyPrng[1], sockets[1])
		));
		std::get<0>(setup).result();
		std::get<1>(setup).result();
		const auto setupEnd = std::chrono::steady_clock::now();
		const auto setupBytes = sockets[0].bytesReceived() + sockets[1].bytesReceived() - setupBytesBegin;

		u64 overflow = 0;
		for (u64 row = 0; row < numSets * numPoints; ++row)
			overflow += dmpf[0].mOverflow[row] ^ dmpf[1].mOverflow[row];

		double expansionMs = 0;
		u64 expansionBytes = 0;
		using ValueVector = typename Context::template Vec<F>;
		for (u64 iteration = 0; iteration < iterations; ++iteration)
		{
			std::array<ValueVector, 2> values{
				context.template makeVec<F>(numSets * numPoints),
				context.template makeVec<F>(numSets * numPoints)
			};
			for (u64 party = 0; party < 2; ++party)
				for (auto& value : values[party])
					context.fromBlock(value, prng.get<block>());
			std::array<Matrix<F>, 2> output{
				Matrix<F>(numSets, domain),
				Matrix<F>(numSets, domain)
			};
			const auto bytesBegin = sockets[0].bytesReceived() + sockets[1].bytesReceived();
			const auto begin = std::chrono::steady_clock::now();
			auto expanded = macoro::sync_wait(macoro::when_all_ready(
				dmpf[0].expand(values[0], partyPrng[0], sockets[0],
					[&](u64 set, u64 point, const F& value) { output[0](set, point) = value; }, context),
				dmpf[1].expand(values[1], partyPrng[1], sockets[1],
					[&](u64 set, u64 point, const F& value) { output[1](set, point) = value; }, context)
			));
			std::get<0>(expanded).result();
			std::get<1>(expanded).result();
			const auto end = std::chrono::steady_clock::now();
			expansionMs += std::chrono::duration<double, std::milli>(end - begin).count();
			expansionBytes += sockets[0].bytesReceived() + sockets[1].bytesReceived() - bytesBegin;
		}

		const auto setupMs = std::chrono::duration<double, std::milli>(setupEnd - setupBegin).count();
		std::cout << "Waterfall DMPF benchmark\n"
			<< "  profile: " << profile << "N\n"
			<< "  field: " << (std::is_same_v<F, block> ? "GF(2^128)" : "u64 additive") << "\n"
			<< "  packed value expansions: " << ValueBatch << "\n"
			<< "  sets / points / columns / domain: " << numSets << " / " << numPoints
			<< " / " << config.numColumns() << " / " << domain << "\n"
			<< "  base OTs (party 0 recv/send): " << counts[0].mRecvCount << " / " << counts[0].mSendCount << "\n"
			<< "  setup: " << setupMs << " ms, " << setupBytes << " bytes\n"
			<< "  overflow rows: " << overflow << "\n"
			<< "  expansion average: " << expansionMs / iterations << " ms, "
			<< expansionBytes / iterations << " bytes\n"
			<< "  per logical expansion: " << expansionMs / iterations / ValueBatch << " ms, "
			<< expansionBytes / iterations / ValueBatch << " bytes\n";
		if (cmd.isSet("details"))
		{
			for (u64 party = 0; party < 2; ++party)
			{
				std::cout << "Party " << party << " detailed timing:\n" << timers[party] << '\n';
				const auto& sparse = dmpf[party].mSparseDpf.mLastProfile;
				std::cout << "  SparseDpf local profile (ms): allocation " << sparse.mAllocateMs
					<< ", dense protocol " << sparse.mDenseProtocolMs
					<< ", dense initialization " << sparse.mDenseInitializeMs
					<< ", correction preparation " << sparse.mCorrectionPrepareMs
					<< ", correction protocol " << sparse.mCorrectionProtocolMs
					<< ", sparse expansion " << sparse.mSparseExpandMs
					<< ", leaves " << sparse.mLeafMs
					<< ", output " << sparse.mOutputMs << '\n'
					<< "  SparseDpf nodes: " << sparse.mExpandedNodes
					<< " expanded, " << sparse.mBatchedNodes
					<< " SIMD-8, " << sparse.mTailNodes << " scalar\n\n";
			}
		}
	}

	inline void WaterfallDmpfBench(const CLP& cmd)
	{
		if (cmd.isSet("block"))
			WaterfallDmpfBenchImpl<block, CoeffCtxGF128>(cmd);
		else
		{
			const auto valueBatch = cmd.getOr<u64>("valueBatch", 1);
			switch (valueBatch)
			{
			case 1:
				WaterfallDmpfBenchImpl<u64, CoeffCtxInteger, 1>(cmd);
				break;
			case 2:
				WaterfallDmpfBenchImpl<std::array<u64, 2>, CoeffCtxArray<u64, 2>, 2>(cmd);
				break;
			case 4:
				WaterfallDmpfBenchImpl<std::array<u64, 4>, CoeffCtxArray<u64, 4>, 4>(cmd);
				break;
			case 8:
				WaterfallDmpfBenchImpl<std::array<u64, 8>, CoeffCtxArray<u64, 8>, 8>(cmd);
				break;
			default:
				throw std::invalid_argument(
					"Waterfall valueBatch must be one of 1, 2, 4, or 8. " LOCATION);
			}
		}
	}
#else
	inline void WaterfallDmpfBench(const CLP& cmd)
	{
		std::cout << "WaterfallDmpfBench requires ENABLE_SPARSE_DPF." << std::endl;
	}
#endif

	inline void WaksmanPermuteBench(const CLP& cmd)
	{
		using coproto::LocalAsyncSocket;

		u64 trials = cmd.getOr("t", 10);
		u64 n = cmd.getOr<u64>("n", 1ull << cmd.getOr("nn", 16));
		bool verbose = cmd.isSet("v");

		// Two-party protocol benchmark.
		const bool useU64 = cmd.isSet("u64");
		Timer timer, protoTimer;

		macoro::thread_pool pool0, pool1;
		auto w0 = pool0.make_work();
		auto w1 = pool1.make_work();

		auto sock = LocalAsyncSocket::makePair();
		PRNG prng0(block(2424523452345, 111124521521455324));
		PRNG prng1(block(5232345632, 5232345632));

		pool0.create_thread();
		pool1.create_thread();
		sock[0].setExecutor(pool0);
		sock[1].setExecutor(pool1);

		if (!useU64)
		{
			// F = block with GF(2) semantics
			using F = block;
			CoeffCtxGF2 ctx;

			std::array<SerialWaksmanPermute, 2> perm;
			perm[0].init(0, n);
			perm[1].init(1, n);

			// Base OTs
			auto bc0 = perm[0].baseOtCount();
			auto bc1 = perm[1].baseOtCount();

			std::array<std::vector<block>, 2> baseRecv;
			std::array<std::vector<std::array<block, 2>>, 2> baseSend;
			std::array<BitVector, 2> baseChoice;

			baseRecv[0].resize(bc0.mRecvCount);
			baseRecv[1].resize(bc1.mRecvCount);
			baseSend[0].resize(bc0.mSendCount);
			baseSend[1].resize(bc1.mSendCount);
			baseChoice[0].resize(bc0.mRecvCount);
			baseChoice[1].resize(bc1.mRecvCount);
			baseChoice[0].randomize(prng0);
			baseChoice[1].randomize(prng0);

			for (u64 i = 0; i < bc0.mRecvCount; ++i)
			{
				baseSend[1][i] = prng0.get();
				baseRecv[0][i] = baseSend[1][i][baseChoice[0][i]];
			}
			for (u64 i = 0; i < bc1.mRecvCount; ++i)
			{
				baseSend[0][i] = prng0.get();
				baseRecv[1][i] = baseSend[0][i][baseChoice[1][i]];
			}

			perm[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
			perm[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);
			perm[0].sample(prng0);
			perm[1].sample(prng1);

			auto in0 = ctx.makeVec<F>(n);
			auto in1 = ctx.makeVec<F>(n);
			for (u64 i = 0; i < n; ++i)
			{
				ctx.fromBlock(in0[i], prng0.get());
				ctx.fromBlock(in1[i], prng1.get());
			}

			if (verbose)
				std::cout << "Serial Waksman apply (GF2/block): n=" << n << " trials=" << trials << (cmd.isSet("mt") ? " [mt]" : "") << std::endl;

			timer.setTimePoint("begin");
			for (u64 t = 0; t < trials; ++t)
			{
				timer.setTimePoint("b");
				auto r = macoro::sync_wait(macoro::when_all_ready(
					perm[0].apply<F, CoeffCtxGF2>(in0, sock[0], ctx) | macoro::start_on(pool0),
					perm[1].apply<F, CoeffCtxGF2>(in1, sock[1], ctx) | macoro::start_on(pool1)));
				std::get<0>(r).result();
				std::get<1>(r).result();
				timer.setTimePoint("apply");
			}

			if (!cmd.isSet("quiet"))
			{
				// Print timer and basic throughput
				std::cout << "Serial Waksman (proto, GF2/block) n=" << n << std::endl;
				std::cout << timer << std::endl;
				std::cout << sock[0].bytesReceived() / trials << " " << sock[1].bytesReceived() / trials << " bytes per trial" << std::endl;
			}
		}
		else
		{
			// F = u64 with integer arithmetic
			using F = u64;
			CoeffCtxInteger ctx;

			std::array<SerialWaksmanPermute, 2> perm;
			perm[0].init(0, n);
			perm[1].init(1, n);

			// Base OTs
			auto bc0 = perm[0].baseOtCount();
			auto bc1 = perm[1].baseOtCount();

			std::array<std::vector<block>, 2> baseRecv;
			std::array<std::vector<std::array<block, 2>>, 2> baseSend;
			std::array<BitVector, 2> baseChoice;

			baseRecv[0].resize(bc0.mRecvCount);
			baseRecv[1].resize(bc1.mRecvCount);
			baseSend[0].resize(bc0.mSendCount);
			baseSend[1].resize(bc1.mSendCount);
			baseChoice[0].resize(bc0.mRecvCount);
			baseChoice[1].resize(bc1.mRecvCount);
			baseChoice[0].randomize(prng0);
			baseChoice[1].randomize(prng0);

			for (u64 i = 0; i < bc0.mRecvCount; ++i)
			{
				baseSend[1][i] = prng0.get();
				baseRecv[0][i] = baseSend[1][i][baseChoice[0][i]];
			}
			for (u64 i = 0; i < bc1.mRecvCount; ++i)
			{
				baseSend[0][i] = prng0.get();
				baseRecv[1][i] = baseSend[0][i][baseChoice[1][i]];
			}

			perm[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
			perm[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);
			perm[0].sample(prng0);
			perm[1].sample(prng1);

			auto in0 = ctx.makeVec<F>(n);
			auto in1 = ctx.makeVec<F>(n);
			for (u64 i = 0; i < n; ++i)
			{
				ctx.fromBlock(in0[i], prng0.get());
				ctx.fromBlock(in1[i], prng1.get());
			}

			if (verbose)
				std::cout << "Serial Waksman apply (u64/integer): n=" << n << " trials=" << trials << (cmd.isSet("mt") ? " [mt]" : "") << std::endl;

			timer.setTimePoint("begin");
			for (u64 t = 0; t < trials; ++t)
			{
				auto r = macoro::sync_wait(macoro::when_all_ready(
					perm[0].apply<F, CoeffCtxInteger>(in0, sock[0], ctx) | macoro::start_on(pool0),
					perm[1].apply<F, CoeffCtxInteger>(in1, sock[1], ctx) | macoro::start_on(pool1)));
				std::get<0>(r).result();
				std::get<1>(r).result();
				timer.setTimePoint("apply");
			}

			if (!cmd.isSet("quiet"))
			{
				std::cout << "Serial Waksman (proto, u64) n=" << n << std::endl;
				std::cout << timer << std::endl;
				std::cout << sock[0].bytesReceived() / trials << " " << sock[1].bytesReceived() / trials << " bytes per trial" << std::endl;
			}
		}
	}

#if defined(ENABLE_SPARSE_DPF)
	inline void BinarySolverBench(const CLP& cmd)
	{
		using coproto::LocalAsyncSocket;

		// Problem size and options
		u64 rows = cmd.getOr<u64>("rows", 32);
		u64 cols = cmd.getOr<u64>("cols", 64);
		u64 gbits = cmd.getOr<u64>("g", 16);
		u64 trials = cmd.getOr("t", 5);
		u64 batch = cmd.getOr<u64>("batch", 64);
		bool doPrint = cmd.isSet("print");

		auto c8 = divCeil(cols, 8);
		auto g8 = divCeil(gbits, 8);

		// Sockets and executors
		macoro::thread_pool pool0, pool1;
		auto w0 = pool0.make_work();
		auto w1 = pool1.make_work();
		pool0.create_thread();
		pool1.create_thread();

		auto sock = LocalAsyncSocket::makePair();
		sock[0].setExecutor(pool0);
		sock[1].setExecutor(pool1);

		// RNGs
		PRNG prng0(block(2424523452345, 111124521521455324));
		PRNG prng1(block(6474567454546, 567546754674345444));

		// Prepare solvers and base OTs (batched)
		std::array<BinarySolver, 2> solver;
		solver[0].init(0, rows, cols, gbits, batch);
		solver[1].init(1, rows, cols, gbits, batch);
		solver[0].mPrint = doPrint;
		solver[1].mPrint = doPrint;

		u64 bc0 = solver[0].baseOtCount();
		u64 bc1 = solver[1].baseOtCount();
		if (bc0 != bc1) throw RTE_LOC;

		std::array<std::vector<std::array<block, 2>>, 2> baseSend;
		std::array<std::vector<block>, 2> baseRecv;
		std::array<BitVector, 2> baseChoice;

		for (u64 p = 0; p < 2; ++p)
		{
			baseSend[p].resize(bc0);
			baseRecv[p].resize(bc0);
			baseChoice[p].resize(bc0);
			baseChoice[p].randomize(prng0);
		}

		for (u64 i = 0; i < bc0; ++i)
		{
			baseSend[1][i] = prng0.get();
			baseRecv[0][i] = baseSend[1][i][baseChoice[0][i]];
			baseSend[0][i] = prng0.get();
			baseRecv[1][i] = baseSend[0][i][baseChoice[1][i]];
		}

		solver[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
		solver[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);

		// Allocate batched inputs/outputs once
		std::vector<Matrix<u8>> M0(batch), M1(batch), Y0(batch), Y1(batch), X0(batch), X1(batch);
		for (u64 b = 0; b < batch; ++b)
		{
			M0[b].resize(rows, c8);
			M1[b].resize(rows, c8);
			Y0[b].resize(rows, g8);
			Y1[b].resize(rows, g8);
			X0[b].resize(cols, g8);
			X1[b].resize(cols, g8);
		}

		// Build MatrixView spans for batched call (reused across trials)
		std::vector<MatrixView<const u8>> M0v, M1v, Y0v, Y1v;
		std::vector<MatrixView<u8>> X0v, X1v;
		M0v.reserve(batch); M1v.reserve(batch);
		Y0v.reserve(batch); Y1v.reserve(batch);
		X0v.reserve(batch); X1v.reserve(batch);
		for (u64 b = 0; b < batch; ++b)
		{
			M0v.emplace_back(M0[b]); M1v.emplace_back(M1[b]);
			Y0v.emplace_back(Y0[b]); Y1v.emplace_back(Y1[b]);
			X0v.emplace_back(X0[b]); X1v.emplace_back(X1[b]);
		}

		Timer timer;
		timer.setTimePoint("begin");

		for (u64 t = 0; t < trials; ++t)
		{
			// Re-init to reset internal multiplier state each trial
			solver[0].init(0, rows, cols, gbits, batch);
			solver[1].init(1, rows, cols, gbits, batch);
			solver[0].mPrint = doPrint;
			solver[1].mPrint = doPrint;
			solver[0].setBaseOts(baseSend[0], baseRecv[0], baseChoice[0]);
			solver[1].setBaseOts(baseSend[1], baseRecv[1], baseChoice[1]);

			// Directly sample shares as random; no clear values, no checking.
			for (u64 b = 0; b < batch; ++b)
			{
				prng0.get(M0[b].data(), M0[b].size());
				prng1.get(M1[b].data(), M1[b].size());
				prng0.get(Y0[b].data(), Y0[b].size());
				prng1.get(Y1[b].data(), Y1[b].size());
				setBytes(X0[b], 0);
				setBytes(X1[b], 0);
			}

			auto r = macoro::sync_wait(macoro::when_all_ready(
				solver[0].solve(M0v, Y0v, X0v, prng0, sock[0]) | macoro::start_on(pool0),
				solver[1].solve(M1v, Y1v, X1v, prng1, sock[1]) | macoro::start_on(pool1)
			));
			std::get<0>(r).result();
			std::get<1>(r).result();

			timer.setTimePoint("solve");
		}

		if (!cmd.isSet("quiet"))
		{
			std::cout << "BinarySolver batched (no-check) m=" << rows << " c=" << cols << " g=" << gbits
				<< " batch=" << batch << std::endl;
			std::cout << timer << std::endl;
			std::cout << sock[0].bytesReceived() / trials << " " << sock[1].bytesReceived() / trials << " bytes per trial" << std::endl;
		}
	}
#else
	inline void BinarySolverBench(const CLP& cmd)
	{
		std::cout << "BinarySolverBench requires ENABLE_SPARSE_DPF." << std::endl;
	}
#endif

	void Goldilocks_Mul_Bench(const CLP& cmd)
	{
		using clock = std::chrono::steady_clock;


		// Pre-generate inputs to avoid timing RNG/pack
		const size_t V = 1ull << cmd.getOr("nn", 16);         // number of vectors
		auto trials = cmd.getOr("t", 10ull);
		const size_t R = cmd.getOr("r", 64ull);              // repeats
		auto quiet = cmd.isSet("q");

		auto benchScalar = [&](const char* name)
			{
				// Pre-generate scalar inputs (same magnitude as 4 lanes per vector)
				const size_t S = V * 4;
				std::vector<Goldilocks> a(S), b(S);
				{
					PRNG prng(CCBlock);
					for (size_t i = 0; i < S; ++i)
					{
						a.data()[i] = prng.get<Goldilocks>();
						b.data()[i] = prng.get<Goldilocks>();
					}
				}

				double total = 0;
				for (u64 jj = 0; jj < trials; ++jj)
				{
					u64 sink = 0;

					// warmup
					for (size_t i = 0; i < std::min<size_t>(S, 1024); ++i)
					{
						osuCrypto::Goldilocks z;
						osuCrypto::Goldilocks::mul(z, a.data()[i], b.data()[i]);
						sink += z.mVal;
					}

					auto t0 = clock::now();
					for (size_t r = 0; r < R; ++r)
					{
						for (size_t i = 0; i < S; ++i)
						{
							osuCrypto::Goldilocks z;
							osuCrypto::Goldilocks::mul(z, a.data()[i], b.data()[i]);
							sink += z.mVal;
						}
					}
					auto t1 = clock::now();

					double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
					const double ops = double(S) * double(R);
					total += ms;

					// giga multiplies per second
					auto Gms = ops / (ms * 1e6);

					if (!quiet)
					{

						std::cout << "[Goldilocks scalar mul bench] " << name
							<< "  time: " << ms << " ms"
							<< "  G muls/s: " << Gms
							<< "  ops: " << ops
							<< "  checksum: " << sink
							<< std::endl;
					}
				}

				if (!quiet)
					std::cout << "avg " << total / trials << std::endl;
			};


		//auto benchBatch = [&](const char* name)
		//	{
		//		// Pre-generate scalar inputs (same magnitude as 4 lanes per vector)
		//		constexpr int w = 2;
		//		const size_t S = V * w;
		//		std::vector<u64> a(S), b(S);
		//		{
		//			PRNG prng(CCBlock);
		//			for (size_t i = 0; i < S; ++i)
		//			{
		//				a.data()[i] = prng.get<u64>();
		//				b.data()[i] = prng.get<u64>();
		//			}
		//		}

		//		double total = 0;
		//		for (u64 jj = 0; jj < trials; ++jj)
		//		{
		//			u64 sink[w];
		//			for (u64 jj = 0; jj < w; ++jj)
		//				sink[jj] = 0;

		//			// warmup
		//			for (size_t i = 0; i < std::min<size_t>(S, 1024); i += w)
		//			{
		//				u64 z[w];
		//				mulPzt22x4<w>(z, a.data() +i, b.data() + i);
		//				for (u64 jj = 0; jj < w; ++jj)
		//					sink[jj] += z[jj];
		//				//sink[2] += z[2].mVal;
		//				//sink[3] += z[3].mVal;
		//			}

		//			auto t0 = clock::now();
		//			for (size_t r = 0; r < R; ++r)
		//			{
		//				for (size_t i = 0; i < S; i += w)
		//				{
		//					u64 z[w];
		//					mulPzt22x4<w>(z, a.data() + i, b.data() + i);
		//					for (u64 jj = 0; jj < w; ++jj)
		//						sink[jj] += z[jj];
		//				}
		//			}
		//			auto t1 = clock::now();

		//			double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
		//			const double ops = double(S) * double(R);
		//			total += ms;

		//			// giga multiplies per second
		//			auto Gms = ops / (ms * 1e6);

		//			if (!quiet)
		//			{

		//				std::cout << "[Goldilocks batch mul bench] " << name
		//					<< "  time: " << ms << " ms"
		//					<< "  G muls/s: " << Gms
		//					<< "  ops: " << ops
		//					<< "  checksum: " << sink
		//					<< std::endl;
		//			}
		//		}

		//		if (!quiet)
		//			std::cout << "avg " << total / trials << std::endl;
		//	};

		benchScalar("Scalar");
		//benchBatch("batch");
	}

	inline void MulxThroughputBench(const CLP& cmd)
	{
#if !(defined(__BMI2__) || (defined(_MSC_VER) && defined(_M_X64)))
		std::cout << "_mulx_u64 (BMI2) not enabled for this target." << std::endl;
		return;
#else
		using clock = std::chrono::steady_clock;

		const size_t V = 1ull << cmd.getOr("nn", 16); // number of operand pairs (must be >= 4 for K=4)
		const size_t R = cmd.getOr("r", 64);          // repeats to amortize overhead
		const u64 trials = cmd.getOr("t", 10);
		const bool quiet = cmd.isSet("q");

		std::vector<u64> A(V), B(V);
		{
			PRNG prng(CCBlock);
			for (size_t i = 0; i < V; ++i) {
				A[i] = prng.get<u64>();
				B[i] = prng.get<u64>();
			}
		}

		auto benchK = [&](int K)
			{
				double total_ms = 0.0;
				for (u64 tt = 0; tt < trials; ++tt)
				{
					volatile u64 sink = 0;

					// Warmup (1024 pairs or as many as we have)
					{
						size_t i = 0, W = std::min<size_t>(V, 1024);
						if (K == 1) {
							for (; i < W; ++i) {
								unsigned long long hi0;
								auto lo0 = _mulx_u64(A[i], B[i], &hi0);
								sink += lo0 + hi0;
							}
						}
						else if (K == 2) {
							for (; i + 1 < W; i += 2) {
								unsigned long long hi0, hi1;
								auto lo0 = _mulx_u64(A[i + 0], B[i + 0], &hi0);
								auto lo1 = _mulx_u64(A[i + 1], B[i + 1], &hi1);
								sink += lo0 + hi0 + lo1 + hi1;
							}
							for (; i < W; ++i) {
								unsigned long long hi0;
								auto lo0 = _mulx_u64(A[i], B[i], &hi0);
								sink += lo0 + hi0;
							}
						}
						else { // K == 4
							for (; i + 3 < W; i += 4) {
								unsigned long long hi0, hi1, hi2, hi3;
								auto lo0 = _mulx_u64(A[i + 0], B[i + 0], &hi0);
								auto lo1 = _mulx_u64(A[i + 1], B[i + 1], &hi1);
								auto lo2 = _mulx_u64(A[i + 2], B[i + 2], &hi2);
								auto lo3 = _mulx_u64(A[i + 3], B[i + 3], &hi3);
								sink += lo0 + hi0 + lo1 + hi1 + lo2 + hi2 + lo3 + hi3;
							}
							for (; i < W; ++i) {
								unsigned long long hi0;
								auto lo0 = _mulx_u64(A[i], B[i], &hi0);
								sink += lo0 + hi0;
							}
						}
					}

					auto t0 = clock::now();
					for (size_t r = 0; r < R; ++r)
					{
						size_t i = 0;
						if (K == 1) {
							for (; i < V; ++i) {
								unsigned long long hi0;
								auto lo0 = _mulx_u64(A[i], B[i], &hi0);
								sink += lo0 + hi0;
							}
						}
						else if (K == 2) {
							for (; i + 1 < V; i += 2) {
								unsigned long long hi0, hi1;
								auto lo0 = _mulx_u64(A[i + 0], B[i + 0], &hi0);
								auto lo1 = _mulx_u64(A[i + 1], B[i + 1], &hi1);
								sink += lo0 + hi0 + lo1 + hi1;
							}
							for (; i < V; ++i) {
								unsigned long long hi0;
								auto lo0 = _mulx_u64(A[i], B[i], &hi0);
								sink += lo0 + hi0;
							}
						}
						else { // K == 4
							for (; i + 3 < V; i += 4) {
								unsigned long long hi0, hi1, hi2, hi3;
								auto lo0 = _mulx_u64(A[i + 0], B[i + 0], &hi0);
								auto lo1 = _mulx_u64(A[i + 1], B[i + 1], &hi1);
								auto lo2 = _mulx_u64(A[i + 2], B[i + 2], &hi2);
								auto lo3 = _mulx_u64(A[i + 3], B[i + 3], &hi3);
								sink += lo0 + hi0 + lo1 + hi1 + lo2 + hi2 + lo3 + hi3;
							}
							for (; i < V; ++i) {
								unsigned long long hi0;
								auto lo0 = _mulx_u64(A[i], B[i], &hi0);
								sink += lo0 + hi0;
							}
						}
					}
					auto t1 = clock::now();

					double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
					const double muls = double(V) * double(R);     // total mulx ops
					const double Gmuls_per_s = muls / (ms * 1e6);   // giga mulx per second

					total_ms += ms;
					if (!quiet) {
						std::cout << "[_mulx_u64 throughput] K=" << K
							<< "  time: " << ms << " ms"
							<< "  G mulx/s: " << Gmuls_per_s
							<< "  ops: " << muls
							<< std::endl;
					}
				}
				if (!quiet) {
					std::cout << "avg(K=" << K << "): " << (total_ms / trials) << " ms" << std::endl;
				}
			};

		benchK(1);
		benchK(2);
		benchK(4);
#endif
	}

	inline void benchmark(CLP& cmd)
	{

		if (cmd.isSet("QC"))
			QCCodeBench(cmd);
		else if (cmd.isSet("silent"))
			SilentOtBench(cmd);
		else if (cmd.isSet("pprf"))
			PprfBench(cmd);
		else if (cmd.isSet("vole2"))
			VoleBench2(cmd);
		else if (cmd.isSet("ea"))
			EACodeBench(cmd);
		else if (cmd.isSet("ec"))
			ExConvCodeBench(cmd);
		else if (cmd.isSet("ecold"))
			ExConvCodeOldBench(cmd);
		else if (cmd.isSet("tungsten"))
			TungstenCodeBench(cmd);
		else if (cmd.isSet("blkacc"))
			BlkAccCodeBench(cmd);
		else if (cmd.isSet("aes"))
			AESBenchmark(cmd);
		else if (cmd.isSet("dpf"))
			RegularDpfBenchmark(cmd);
		else if (cmd.isSet("triDpf"))
			TernaryDpfBenchmark(cmd);
		else if (cmd.isSet("foleage"))
			FoleageBenchmark(cmd);
		else if (cmd.isSet("silentTriple"))
			SilentOtTripleBenchmark(cmd);
		else if (cmd.isSet("revCuckoo"))
			RevCuckooBench(cmd);
		else if (cmd.isSet("sum"))
			SumDmpfBench(cmd);
		else if (cmd.isSet("ntt"))
			NttBench(cmd);
		else if (cmd.isSet("ring"))
			RingLpnBench(cmd);
		else if (cmd.isSet("waksman"))
			WaksmanPermuteBench(cmd);
		else if (cmd.isSet("waterfallScatter"))
			WaterfallScatterPermuteBench(cmd);
		else if (cmd.isSet("waterfall"))
			WaterfallDmpfBench(cmd);
		else if (cmd.isSet("binSolve"))
			BinarySolverBench(cmd);
		else if (cmd.isSet("transpose"))
			transpose(cmd);
		else if (cmd.isSet("goldilocks"))
			Goldilocks_Mul_Bench(cmd);
		else if (cmd.isSet("mulx"))
			MulxThroughputBench(cmd);
		else
		{
			std::cout << "unknown benchmark, opts:" << std::endl;
			std::cout << "  -QC" << std::endl;
			std::cout << "  -silent" << std::endl;
			std::cout << "  -pprf [-halfTree]" << std::endl;
			std::cout << "  -vole2" << std::endl;
			std::cout << "  -ea" << std::endl;
			std::cout << "  -ec" << std::endl;
			std::cout << "  -ecold" << std::endl;
			std::cout << "  -tungsten" << std::endl;
			std::cout << "  -blkacc" << std::endl;
			std::cout << "  -aes" << std::endl;
			std::cout << "  -dpf" << std::endl;
			std::cout << "  -triDpf" << std::endl;
			std::cout << "  -foleage [-trace]" << std::endl;
			std::cout << "  -silentTriple" << std::endl;
			std::cout << "  -revCuckoo" << std::endl;
			std::cout << "  -waterfall" << std::endl;
			std::cout << "  -ntt" << std::endl;
			std::cout << "  -sum" << std::endl;
			std::cout << "  -ring" << std::endl;
			std::cout << "  -waksman" << std::endl;
			std::cout << "  -waterfallScatter" << std::endl;
			std::cout << "  -binSolve" << std::endl;
			std::cout << "  -transpose" << std::endl;
		}
	}
}

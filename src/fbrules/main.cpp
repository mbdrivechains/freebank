// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// fbrules: main(). One job on stdin, the answer on stdout (rules.cpp). No files, no network, no clock, no environment.

#include <net.h>
#include <wallet/wallet.h>

#include <cstdlib>
#include <memory>

namespace fbrules { int Run(); }

std::unique_ptr<CConnman> g_connman;
[[noreturn]] void Shutdown(void*) { std::exit(1); }
void StartShutdown() { std::exit(1); }
bool ShutdownRequested() { return false; }
// The node's BMM timer (rpc/misc.cpp, from l1sync.cpp's loop) and its BMM block builder's wallet calls (miner.cpp) never
// run here. These keep the RPC server and the wallet out of the program; reaching one would end it (no answer).
bool BMMTimerTick() { std::abort(); }
std::vector<CWalletRef> GetWallets() { std::abort(); }
void CWallet::GetScriptForMining(std::shared_ptr<CReserveScript>&) { std::abort(); }

int main() { return fbrules::Run(); }

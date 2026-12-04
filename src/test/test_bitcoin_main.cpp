// Copyright (c) 2011-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#define BOOST_TEST_MODULE Bitcoin Test Suite

#include <net.h>

#include <boost/test/unit_test.hpp>

#include <atomic>

std::unique_ptr<CConnman> g_connman;

[[noreturn]] void Shutdown(void* parg)
{
  std::exit(EXIT_SUCCESS);
}

// A shutdown request is a flag, as in the node (init.cpp), not an exit (12-04, CR1-7). Until then StartShutdown exited
// the binary with success, so a test that reached AbortNode ended the run there, silently, rc 0. BasicTestingSetup's
// teardown fails a test that leaves the flag set; a test that stops the node on purpose checks ShutdownRequested() and
// clears it with ClearTestShutdownRequest().
static std::atomic<bool> g_fTestShutdownRequested{false};

void StartShutdown()
{
  g_fTestShutdownRequested = true;
}

bool ShutdownRequested()
{
  return g_fTestShutdownRequested;
}

void ClearTestShutdownRequest()
{
  g_fTestShutdownRequested = false;
}

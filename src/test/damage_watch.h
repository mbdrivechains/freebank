// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_DAMAGE_WATCH_H
#define BITCOIN_TEST_DAMAGE_WATCH_H

#include <damage.h>

#include <memory>

/** Tests: a damage scope read the way the clock-record flag was (damage.h). Seen(): did a read inside it record damage
 *  since the last Reset()? A block-path scope, so it keeps what is recorded inside it. */
class TestDamageWatch
{
public:
    TestDamageWatch() : pScope(new DamageScope(DamagePath::Block)) {}
    ~TestDamageWatch() { Close(); }
    bool Seen() { return pScope->Damaged(); }
    void Reset()
    {
        Close();
        pScope.reset(new DamageScope(DamagePath::Block));
    }

private:
    void Close()
    {
        const bool fSeen = pScope->Damaged();   // consulted: the scope's owner is the test
        (void)fSeen;
        pScope.reset();
    }
    std::unique_ptr<DamageScope> pScope;
};

#endif // BITCOIN_TEST_DAMAGE_WATCH_H

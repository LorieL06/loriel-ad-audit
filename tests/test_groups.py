from ad_audit.groups import Membership, MembershipGraph

from helpers import directory, group, principal


def test_direct_and_nested_membership():
    alice = principal("alice")
    bob = principal("bob")
    tier0 = group("Tier0", [bob])
    admins = group("Domain Admins", [alice, tier0], rid=512)
    builtin = group("Administrators", [admins], sid="S-1-5-32-544")
    graph = MembershipGraph(directory(alice, bob, tier0, admins, builtin))
    assert graph.privileged_memberships(alice.key) == [
        Membership("Domain Admins", ()),
        Membership("Administrators", ("Domain Admins",)),
    ]
    memberships = graph.privileged_memberships(bob.key)
    assert memberships[0].describe() == "Domain Admins via Tier0"
    assert memberships[1].describe() == "Administrators via Tier0 > Domain Admins"


def test_cycle_terminates_and_is_reported():
    user = principal("ops")
    first = group("A", [user])
    second = group("B", [first])
    first.members.append(second.dn)
    admins = group("Domain Admins", [second], rid=512)
    graph = MembershipGraph(directory(user, first, second, admins))
    assert [m.describe() for m in graph.privileged_memberships(user.key)] == ["Domain Admins via A > B"]
    assert first.key not in graph.ancestors(first.key)
    assert graph.cycles() == [("A", "B")]


def test_self_membership_cycle():
    loop = group("Loop", [])
    loop.members.append(loop.dn)
    graph = MembershipGraph(directory(loop))
    assert graph.ancestors(loop.key) == {}
    assert graph.cycles() == []


def test_member_of_backlink_to_unloaded_group_uses_name():
    user = principal("eve", member_of=["CN=Enterprise Admins,CN=Users,DC=corp,DC=example"])
    graph = MembershipGraph(directory(user))
    assert graph.privileged_memberships(user.key)[0].group == "Enterprise Admins"


def test_sid_beats_name():
    fake = group("Domain Admins", [principal("x")], sid="S-1-5-21-9-9-9-1500")
    graph = MembershipGraph(directory(fake))
    assert graph.privileged_label(fake.key) is None
    foreign = group("Weird", [], sid="S-1-5-80-1")
    assert MembershipGraph(directory(foreign)).privileged_label(foreign.key) is None


def test_primary_group_id_counts():
    dummy = principal("dummy", primary_group_id=512)
    graph = MembershipGraph(directory(dummy))
    assert graph.privileged_memberships(dummy.key)[0].group == "Domain Admins"
    loaded = group("DA renamed", [], rid=512)
    other = principal("other", primary_group_id=512)
    graph = MembershipGraph(directory(other, loaded))
    assert graph.privileged_memberships(other.key) == [Membership("Domain Admins", ())]
    unknown = principal("unknown", primary_group_id=4242)
    assert MembershipGraph(directory(unknown)).ancestors(unknown.key) == {}


def test_protected_users_and_protected_groups():
    user = principal("zk")
    protected = group("Protected Users", [user], rid=525)
    printers = group("Print Operators", [user], sid="S-1-5-32-550")
    graph = MembershipGraph(directory(user, protected, printers))
    assert graph.in_protected_users(user.key)
    assert graph.privileged_memberships(user.key) == []
    assert [m.group for m in graph.protected_memberships(user.key)] == ["Print Operators"]
    by_name = principal("n", member_of=["CN=Protected Users,CN=Users,DC=corp,DC=example"])
    assert MembershipGraph(directory(by_name)).in_protected_users(by_name.key)


def test_name_of_unknown_key():
    graph = MembershipGraph(directory(principal("solo")))
    assert graph.name_of("cn=ghost") == "cn=ghost"

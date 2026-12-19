use strict;
use warnings;
use blib;
use Test::More tests => 4;

use_ok('Mail::SPF_XS');

my $srv = Mail::SPF_XS::Server->new({
    dnstype => Mail::SPF_XS::SPF_DNS_ZONE(),
});
is($srv->resolver->add('example.test', Mail::SPF_XS::ns_t_txt(),
    Mail::SPF_XS::NETDB_SUCCESS(), 'v=spf1 ip4:192.0.2.1 -all'),
    0, 'installed TXT record in offline DNS zone');

for my $case (['192.0.2.1', 'pass'], ['192.0.2.2', 'fail']) {
    my $req = Mail::SPF_XS::Request->new({
        ip_address => $case->[0],
        identity => 'sender@example.test',
    });
    my $res = $srv->process($req);
    is($res->code, $case->[1], "SPF result for $case->[0]");
}

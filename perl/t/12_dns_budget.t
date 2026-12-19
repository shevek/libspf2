use strict;
use warnings;
use blib;
use Test::More;
use Mail::SPF_XS;

my $srv = Mail::SPF_XS::Server->new({
    dnstype => Mail::SPF_XS::SPF_DNS_ZONE(),
});

sub record {
    my ($domain, $terms) = @_;
    is($srv->resolver->add($domain, Mail::SPF_XS::ns_t_txt(),
        Mail::SPF_XS::NETDB_SUCCESS(), "v=spf1 $terms"), 0, "add $domain");
}

record('miss.test', '-all');
record('hit.test', '+all');
record('child.test', 'include:miss.test -all');
record('alias.test', 'redirect=hit.test');

# Each child costs two terms, including its unsuccessful nested include.
my $ten = 'include:child.test ' x 5;
my $nine = 'include:miss.test ' x 9;
for my $case (
    ['exact.test', $ten . '+all', 'pass'],
    ['siblings.test', $ten . 'include:hit.test', 'permerror'],
    ['nested.test', $nine . 'include:child.test +all', 'permerror'],
    ['redirect.test', $nine . 'include:alias.test', 'permerror'],
    ['tenth.test', $nine . 'include:hit.test', 'pass'],
) {
    my ($domain, $terms, $expected) = @$case;
    record($domain, $terms);
    my $req = Mail::SPF_XS::Request->new({
        ip_address => '192.0.2.1',
        identity => 'sender@' . $domain,
    });
    my $res = $srv->process($req);
    is($res->code, $expected, $domain);
    is($res->error, 'Mechanisms used too many DNS lookups', "$domain limit")
        if $expected eq 'permerror';
}
done_testing();

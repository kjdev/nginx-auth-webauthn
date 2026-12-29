use lib 't/lib';
use Test::Nginx::Socket 'no_plan';
use File::Temp ();

# Signing keys are generated per run so that no private key lives in the tree.
our $DIR = File::Temp::tempdir(CLEANUP => 1);

sub genkey {
    my ($name, @args) = @_;
    system("openssl genpkey @args -out $DIR/$name.pem >/dev/null 2>&1") == 0
        or die "genpkey $name failed";
}

genkey('es256', '-algorithm EC -pkeyopt ec_paramgen_curve:P-256');
genkey('es384', '-algorithm EC -pkeyopt ec_paramgen_curve:P-384');
genkey('rsa2048', '-algorithm RSA -pkeyopt rsa_keygen_bits:2048');
genkey('rsa1024', '-algorithm RSA -pkeyopt rsa_keygen_bits:1024');
genkey('rsabigexp', '-algorithm RSA -pkeyopt rsa_keygen_bits:2048',
       '-pkeyopt rsa_keygen_pubexp:18446744073709551617');
genkey('rsapss', '-algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048');

# $main::DIR is not visible to nginx, so expand it while the blocks are loaded.
add_block_preprocessor(sub {
    my $block = shift;
    my $config = $block->config;
    $config =~ s/__KEYDIR__/$DIR/g;
    $block->set_value('config', $config);
});

run_tests();

__DATA__

=== jwt key: ES256 with a P-256 key starts
--- config
    auth_webauthn_jwt_alg ES256;
    auth_webauthn_jwt_secret_file __KEYDIR__/es256.pem;
    location = /t { auth_webauthn on; }
--- request
GET /t
--- error_code: 401



=== jwt key: RS256 with a 2048 bit RSA key starts
--- config
    auth_webauthn_jwt_alg RS256;
    auth_webauthn_jwt_secret_file __KEYDIR__/rsa2048.pem;
    location = /t { auth_webauthn on; }
--- request
GET /t
--- error_code: 401



=== jwt key: HS256 with a PEM file is refused
--- config
    auth_webauthn_jwt_secret_file __KEYDIR__/es256.pem;
    location = /t { auth_webauthn on; }
--- must_die
--- error_log
cannot be used to sign with HS256



=== jwt key: RS256 with a 1024 bit RSA key is refused
--- config
    auth_webauthn_jwt_alg RS256;
    auth_webauthn_jwt_secret_file __KEYDIR__/rsa1024.pem;
    location = /t { auth_webauthn on; }
--- must_die
--- error_log
cannot be used to sign with RS256



=== jwt key: RS256 with a public exponent over 64 bits is refused
--- config
    auth_webauthn_jwt_alg RS256;
    auth_webauthn_jwt_secret_file __KEYDIR__/rsabigexp.pem;
    location = /t { auth_webauthn on; }
--- must_die
--- error_log
cannot be used to sign with RS256



=== jwt key: RS256 with an RSA-PSS key is refused
--- config
    auth_webauthn_jwt_alg RS256;
    auth_webauthn_jwt_secret_file __KEYDIR__/rsapss.pem;
    location = /t { auth_webauthn on; }
--- must_die
--- error_log
cannot be used to sign with RS256



=== jwt key: ES256 with a P-384 key is refused
--- config
    auth_webauthn_jwt_alg ES256;
    auth_webauthn_jwt_secret_file __KEYDIR__/es384.pem;
    location = /t { auth_webauthn on; }
--- must_die
--- error_log
cannot be used to sign with ES256



=== jwt key: an inherited key that does not fit the location alg is refused
--- config
    auth_webauthn_jwt_alg ES256;
    auth_webauthn_jwt_secret_file __KEYDIR__/es256.pem;
    auth_webauthn on;
    location = /t { auth_webauthn_jwt_alg RS256; }
--- must_die
--- error_log
cannot be used to sign with RS256

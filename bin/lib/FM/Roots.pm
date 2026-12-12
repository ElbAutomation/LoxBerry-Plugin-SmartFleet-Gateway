package FM::Roots;

# Die eingebauten Vertrauenswurzeln.
#
# DIESE DATEI WIRD VON tools/pki/fm-pki root-init ERZEUGT.
# Nicht von Hand bearbeiten - der naechste Lauf ueberschreibt sie.

use strict;
use warnings;
use FM::B64 qw(b64u_decode);

our %ROOTS_B64 = (
    'root:a' => 'bePsnrlnd2-UIfqhfpsepdD4V_ZOcWBPy1RM_qF112Y',
    'root:b' => 'GB8RPHDSTd_QZpSosIQVWtI1va6CwmCV2edyv_smkT4',
);

sub roots {
    my %out;
    for my $id (keys %ROOTS_B64) {
        next if !$ROOTS_B64{$id};
        $out{$id} = b64u_decode($ROOTS_B64{$id});
    }
    return \%out;
}

1;

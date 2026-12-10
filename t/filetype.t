package Mail::MIMEDefang::Unit::FileType;

use strict;
use warnings;
use lib qw(modules/lib);
use base qw(Mail::MIMEDefang::Unit);
use Test::Most;

use File::Temp ();
use MIME::Entity;

use Mail::MIMEDefang::MIME::FileType qw(md_file_type md_file_type_from_name
                                        md_file_type_mismatch md_file_type_dangerous
                                        md_entity_file_type_mismatch
                                        md_entity_file_type_dangerous);

my $Dir = File::Temp::tempdir(CLEANUP => 1);

# Writes $data to a file named $name in the temporary directory
sub write_file {
  my ($name, $data) = @_;
  my $path = "$Dir/$name";
  open(my $fh, '>:raw', $path) or die "$path: $!";
  print $fh $data;
  close($fh);
  return $path;
}

# 512-byte POSIX (ustar) tar header for a file called $name
sub tar_header {
  my ($name, $magic) = @_;
  my $hdr = pack('a100 a8 a8 a8 a12 a12 A8 a1 a100 a6 a2 a32 a32 a8 a8 a155 a12',
                 $name, "0000644", "0001750", "0001750", sprintf("%011o", 4),
                 sprintf("%011o", 0), '', '0', '', $magic, ($magic ? '00' : ''),
                 '', '', '', '', '', '');
  my $sum = unpack('%32C*', $hdr);
  substr($hdr, 148, 8, sprintf("%06o\x00 ", $sum));
  return $hdr;
}

my $PAD = "\x00" x 600;
my %Samples = (
  rar4  => "Rar!\x1a\x07\x00" . $PAD,
  rar5  => "Rar!\x1a\x07\x01\x00" . $PAD,
  zip   => "PK\x03\x04" . $PAD,
  '7z'  => "7z\xBC\xAF\x27\x1C" . $PAD,
  gzip  => "\x1F\x8B\x08\x00" . $PAD,
  bzip2 => "BZh91AY&SY" . $PAD,
  xz    => "\xFD7zXZ\x00" . $PAD,
  zstd  => "\x28\xB5\x2F\xFD" . $PAD,
  cab   => "MSCF\x00\x00\x00\x00" . $PAD,
  ace   => "\x00" x 7 . "**ACE**" . $PAD,
  lzh   => "\x00\x00-lh5-" . $PAD,
  arj   => "\x60\xEA\x28\x00" . $PAD,
  ole2  => "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" . $PAD,
  one   => "\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3" . $PAD,
  chm   => "ITSF\x03\x00\x00\x00" . $PAD,
  lnk   => "\x4C\x00\x00\x00\x01\x14\x02\x00" . $PAD,
  tnef  => "\x78\x9F\x3E\x22\x01\x00" . $PAD,
  elf   => "\x7FELF\x02\x01\x01" . $PAD,
  exe   => "MZ\x90\x00" . ("\x00" x 56) . pack('V', 64) . "PE\x00\x00" . $PAD,
  pdf   => "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n" . $PAD,
  rtf   => "{\\rtf1\\ansi\\deff0 hello}",
  jpeg  => "\xFF\xD8\xFF\xE0\x00\x10JFIF" . $PAD,
  png   => "\x89PNG\r\n\x1A\n" . $PAD,
  gif   => "GIF89a" . $PAD,
  bmp   => "BM\x46\x00\x00\x00\x00\x00\x00\x00\x36\x00" . $PAD,
  webp  => "RIFF\x24\x00\x00\x00WEBPVP8 " . $PAD,
  tiff  => "II\x2A\x00\x08\x00\x00\x00" . $PAD,
  iso   => ("\x00" x 0x8001) . "CD001\x01" . $PAD,
  tar   => tar_header("a.exe", "ustar") . $PAD,
);

sub t_signatures : Test(30)
{
  foreach my $name (sort keys %Samples) {
    my $want = $name;
    $want =~ s/^rar\d$/rar/;
    is(md_file_type(write_file("sample-$name", $Samples{$name})), $want, "$name detected");
  }
  is(md_file_type("$Dir/does-not-exist"), undef, 'missing file');
}

sub t_unknown : Test(5)
{
  is(md_file_type(write_file('text', "MZone report\nplain text, nothing else\n" x 10)), undef,
     'text starting with MZ is not a program');
  is(md_file_type(write_file('html', "<html><body>hi</body></html>\n")), undef, 'html');
  is(md_file_type(write_file('empty', '')), undef, 'empty file');

  is(md_file_type(write_file('v7tar', tar_header("a.exe", "") . $PAD)), undef,
     'old tar without magic is not recognised');
  is(md_file_type(write_file('zeros', "\x00" x 2048)), undef, 'zero blocks');
}

sub t_from_name : Test(7)
{
  is_deeply([md_file_type_from_name('x.TAR')], ['tar'], 'case-insensitive');
  is_deeply([md_file_type_from_name('x.tar.gz')], ['gzip'], 'compound extension');
  is_deeply([md_file_type_from_name('x.docx')], ['zip'], 'OOXML is zip');
  is_deeply([md_file_type_from_name('x.doc')], ['ole2', 'rtf'], 'doc may be RTF');
  is_deeply([md_file_type_from_name('x.pdf. .')], ['pdf'], 'trailing dots and spaces');
  is_deeply([md_file_type_from_name('x.dat')], [], 'unknown extension');
  is_deeply([md_file_type_from_name(undef)], [], 'no name');
}

sub t_mismatch : Test(11)
{
  my $rar = write_file('rar5', $Samples{rar5});
  is_deeply([md_file_type_mismatch($rar, 'evil.tar')], ['tar', 'rar'], 'RAR named .tar');
  is(scalar(md_file_type_mismatch($rar, 'evil.tar')), 'rar', 'scalar context');
  is_deeply([md_file_type_mismatch($rar, 'evil.docx')], ['docx', 'rar'], 'RAR named .docx');
  is_deeply([md_file_type_mismatch($rar, 'evil.rar')], [], 'RAR named .rar');
  is(scalar(md_file_type_mismatch($rar, 'evil.dat')), 0, 'unknown extension: no opinion');

  is_deeply([md_file_type_mismatch("t/data/multi.7z", 'x.zip')], ['zip', '7z'], '7z named .zip');
  is_deeply([md_file_type_mismatch(write_file('zip', $Samples{zip}), 'x.docx')], [], 'docx is zip');
  is_deeply([md_file_type_mismatch(write_file('ole2', $Samples{ole2}), 'x.doc')], [], 'doc is OLE2');
  is_deeply([md_file_type_mismatch(write_file('rtf', $Samples{rtf}), 'x.doc')], [], 'doc may be RTF');
  is_deeply([md_file_type_mismatch(write_file('html', "<html></html>\n"), 'x.doc')], [],
            'unrecognised content: no opinion');
  is_deeply([md_file_type_mismatch(write_file('gzip', $Samples{gzip}), 'x.tar')], ['tar', 'gzip'],
            'compressed tarball named .tar');
}

my $DANGEROUS = '^(exe|elf|lnk|one|chm|iso|rar|7z|zip|cab|arj|lzh|ace|gzip|bzip2|xz|zstd|tar)$';

sub t_dangerous : Test(12)
{
  my $exe = write_file('exe', $Samples{exe});
  my $rar = write_file('rar4', $Samples{rar4});
  my $zip = write_file('zip', $Samples{zip});

  is(md_file_type_dangerous($exe, 'report.pdf', $DANGEROUS), 'exe', 'program named .pdf');
  is(md_file_type_dangerous($rar, 'photo.jpg', $DANGEROUS), 'rar', 'RAR named .jpg');
  is(md_file_type_dangerous($zip, 'data.dat', $DANGEROUS), 'zip', 'zip with unknown extension');
  is(md_file_type_dangerous($exe, '', $DANGEROUS), 'exe', 'program without a name');
  is(md_file_type_dangerous($zip, 'x.zip', $DANGEROUS), 0, 'zip named .zip');
  is(md_file_type_dangerous($zip, 'x.docx', $DANGEROUS), 0, 'zip named .docx');
  is(md_file_type_dangerous(write_file('pdf', $Samples{pdf}), 'x.dat', $DANGEROUS), 0, 'PDF is not dangerous');
  is(md_file_type_dangerous(write_file('tnef', $Samples{tnef}), 'winmail.dat', $DANGEROUS), 0, 'winmail.dat');
  is(md_file_type_dangerous($rar, 'winmail.dat', $DANGEROUS), 'rar', 'RAR named winmail.dat');

  is(md_file_type_dangerous($rar, 'photo.jpg', '^exe$'), 0, 'only the types matching the regexp');
  is(md_file_type_dangerous($exe, 'report.pdf', 'EXE'), 'exe', 'case-insensitive');
  is(md_file_type_dangerous($exe, 'report.pdf'), 0, 'no regexp: nothing reported');
}

sub t_entity : Test(6)
{
  my $rar = write_file('invoice.bin', $Samples{rar5});
  my $entity = MIME::Entity->build(Path => $rar, Type => 'application/x-tar',
                                   Filename => 'invoice.tar', Encoding => 'base64');
  is_deeply([md_entity_file_type_mismatch($entity)], ['tar', 'rar'], 'entity: RAR named .tar');
  is(md_entity_file_type_dangerous($entity, $DANGEROUS), 'rar', 'entity: dangerous');
  is(md_entity_file_type_dangerous($entity, '^exe$'), 0, 'entity: type not in the regexp');

  # A mismatch on Content-Type: name alone is enough
  my $both = MIME::Entity->build(Path => $rar, Type => 'application/octet-stream',
                                 Filename => 'invoice.rar', Encoding => 'base64');
  $both->head->mime_attr('Content-Type.name' => 'invoice.tar');
  is(scalar(md_entity_file_type_mismatch($both)), 'rar', 'mismatch on Content-Type name');

  my $noname = MIME::Entity->build(Path => write_file('exe', $Samples{exe}),
                                   Type => 'application/octet-stream', Encoding => 'base64');
  is(md_entity_file_type_dangerous($noname, $DANGEROUS), 'exe', 'part without a file name');

  my $tnef = MIME::Entity->build(Path => write_file('winmail.dat', $Samples{tnef}),
                                 Type => 'application/ms-tnef', Filename => 'winmail.dat',
                                 Encoding => 'base64');
  is(md_entity_file_type_dangerous($tnef, $DANGEROUS), 0, 'real winmail.dat');
}

__PACKAGE__->runtests();

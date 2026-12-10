#
# This program may be distributed under the terms of the GNU General
# Public License, Version 2.
#

=head1 NAME

Mail::MIMEDefang::MIME::FileType - detect attachments whose name lies about their content

=head1 SYNOPSIS

In F<mimedefang-filter>, the functions are available without any C<use>
line: L<Mail::MIMEDefang::Utils> exports small wrappers that load this
module the first time one of them is called.

  sub filter {
    my ($entity, $fname, $ext, $type) = @_;

    my $dangerous = '^(exe|elf|lnk|one|chm|iso|rar|7z|zip|cab|arj|lzh|ace|gzip|bzip2|xz|zstd|tar)$';
    if (my $real = md_entity_file_type_dangerous($entity, $dangerous)) {
      return action_bounce("Attachment content ($real) does not match its name");
    }
    if (my ($claimed, $real) = md_entity_file_type_mismatch($entity)) {
      return action_bounce("Attachment is a $real file disguised as .$claimed");
    }
    return action_accept();
  }

=head1 DESCRIPTION

Spammers send archives with a misleading extension, for instance a RAR
archive named F<invoice.tar>: filters that choose how to look inside an
archive from its name then fail to list it and let it through.

This module identifies a file from its first bytes ("magic numbers"), with
no external program and no extra Perl module, and compares the result with
what the file name promises.  Content it does not recognise always gives
"no opinion", so mail is never blocked because a format is unknown.

The module is not loaded by F<mimedefang.pl>; it is compiled the first time
a filter calls one of its functions.

Recognised types (the names returned by C<md_file_type>):

  archives:   rar zip 7z gzip bzip2 xz zstd tar cab arj lzh ace iso
  programs:   exe elf
  documents:  ole2 (doc/xls/ppt/msi/msg) pdf rtf one chm lnk tnef
  images:     jpeg png gif bmp webp tiff

Tar archives are recognised from their POSIX/GNU C<ustar> header; old
v7 tar archives, which carry no signature, are not.

=head1 VARIABLES

=over 4

=item %Mail::MIMEDefang::MIME::FileType::ExtTypes

Maps a lower-case file extension, without the leading dot, to an array
reference of the types that extension may contain.  Compound extensions such
as C<tar.gz> are looked up before the last extension.  A filter can add or
change entries, e.g.

  $Mail::MIMEDefang::MIME::FileType::ExtTypes{'dat'} = ['tnef'];

=back

=head1 METHODS

=over 4

=cut

package Mail::MIMEDefang::MIME::FileType;

use strict;
use warnings;

use MIME::Words qw(decode_mimewords);

use Mail::MIMEDefang qw(md_syslog);

require Exporter;
our @ISA = qw(Exporter);
our @EXPORT_OK = qw(md_file_type md_file_type_from_name
                    md_file_type_mismatch md_file_type_dangerous
                    md_entity_file_type_mismatch md_entity_file_type_dangerous);

# Enough to reach the ISO9660/UDF volume descriptor at 0x8001.
use constant HEAD_BYTES => 36864;

# [ type, offset, regexp ]: checked in order, first match wins.
# Strong signatures (4 bytes or more) come first, then the ISO volume
# descriptor, then short signatures that could match by chance.
my @Signatures = (
  [ 'rar',   0,      qr/\ARar!\x1A\x07(?:\x00|\x01\x00)/ ],
  [ '7z',    0,      qr/\A7z\xBC\xAF\x27\x1C/ ],
  [ 'zip',   0,      qr/\APK(?:\x03\x04|\x05\x06|\x07\x08)/ ],
  [ 'xz',    0,      qr/\A\xFD7zXZ\x00/ ],
  [ 'zstd',  0,      qr/\A\x28\xB5\x2F\xFD/ ],
  [ 'cab',   0,      qr/\AMSCF\x00\x00\x00\x00/ ],
  [ 'ace',   7,      qr/\A\*\*ACE\*\*/ ],
  [ 'ole2',  0,      qr/\A\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1/ ],
  [ 'one',   0,      qr/\A\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3/ ],
  [ 'lnk',   0,      qr/\A\x4C\x00\x00\x00\x01\x14\x02\x00/ ],
  [ 'chm',   0,      qr/\AITSF/ ],
  [ 'tnef',  0,      qr/\A\x78\x9F\x3E\x22/ ],
  [ 'elf',   0,      qr/\A\x7FELF/ ],
  [ 'png',   0,      qr/\A\x89PNG\r\n\x1A\n/ ],
  [ 'gif',   0,      qr/\AGIF8[79]a/ ],
  [ 'webp',  0,      qr/\ARIFF.{4}WEBP/s ],
  [ 'tiff',  0,      qr/\A(?:II\x2A\x00|MM\x00\x2A)/ ],
  [ 'rtf',   0,      qr/\A\{\\rtf/ ],
  [ 'pdf',   0,      qr/\A.{0,1019}%PDF-/s ],
  [ 'tar',   257,    qr/\Austar/ ],
  [ 'iso',   0x8001, qr/\A(?:CD001|BEA01|NSR0[23])/ ],
  [ 'lzh',   2,      qr/\A-l(?:h[0-7d]|z[s45])-/ ],
  [ 'bzip2', 0,      qr/\ABZh[1-9]/ ],
  [ 'gzip',  0,      qr/\A\x1F\x8B\x08/ ],
  [ 'jpeg',  0,      qr/\A\xFF\xD8\xFF/ ],
  [ 'bmp',   0,      qr/\ABM.{4}\x00\x00\x00\x00/s ],
  [ 'arj',   0,      qr/\A\x60\xEA/ ],
);

our %ExtTypes = (
  # archives
  'tar'     => ['tar'],
  'gz'      => ['gzip'],
  'tgz'     => ['gzip'],
  'tar.gz'  => ['gzip'],
  'bz2'     => ['bzip2'],
  'tbz'     => ['bzip2'],
  'tbz2'    => ['bzip2'],
  'tar.bz2' => ['bzip2'],
  'xz'      => ['xz'],
  'txz'     => ['xz'],
  'tar.xz'  => ['xz'],
  'zst'     => ['zstd'],
  'tar.zst' => ['zstd'],
  'zip'     => ['zip'],
  'rar'     => ['rar'],
  '7z'      => ['7z'],
  'cab'     => ['cab'],
  'arj'     => ['arj'],
  'lzh'     => ['lzh'],
  'lha'     => ['lzh'],
  'ace'     => ['ace'],
  'iso'     => ['iso'],
  # ZIP-based documents
  (map { ($_ => ['zip']) } qw(docx docm dotx xlsx xlsm xltx pptx pptm ppsx
                             odt ods odp jar apk epub xpi)),
  # OLE2 documents; Word also saves RTF under .doc
  'doc'     => ['ole2', 'rtf'],
  'dot'     => ['ole2', 'rtf'],
  'xls'     => ['ole2'],
  'ppt'     => ['ole2'],
  'msi'     => ['ole2'],
  'msg'     => ['ole2'],
  'pdf'     => ['pdf'],
  'rtf'     => ['rtf'],
  'one'     => ['one'],
  'chm'     => ['chm'],
  'lnk'     => ['lnk'],
  # images
  'jpg'     => ['jpeg'],
  'jpeg'    => ['jpeg'],
  'jpe'     => ['jpeg'],
  'png'     => ['png'],
  'gif'     => ['gif'],
  'bmp'     => ['bmp'],
  'webp'    => ['webp'],
  'tif'     => ['tiff'],
  'tiff'    => ['tiff'],
);

=item md_file_type($path)

Returns the type of the file at C<$path> as found from its content, or
C<undef> when the type is not recognised or the file cannot be read.

=cut

sub md_file_type {
  my ($path) = @_;
  return unless defined $path and -f $path;

  open(my $fh, '<:raw', $path) or return;
  my $buf = '';
  my $n = read($fh, $buf, HEAD_BYTES);
  close($fh);
  return unless $n;
  return _detect($buf);
}

sub _detect {
  my ($buf) = @_;

  foreach my $sig (@Signatures) {
    my ($type, $offset, $re) = @$sig;
    next if length($buf) <= $offset;
    next unless substr($buf, $offset) =~ $re;
    # Two-byte signature: check the header size too
    next if $type eq 'arj' and !_is_arj($buf);
    return $type;
  }
  # "MZ": require a PE header or binary data, so that a text file
  # starting with "MZ" is not taken for a program
  return 'exe' if _is_exe($buf);
  return;
}

sub _is_exe {
  my ($buf) = @_;
  return 0 unless substr($buf, 0, 2) eq 'MZ' and length($buf) >= 64;
  my $pe = unpack('V', substr($buf, 0x3C, 4));
  return 1 if $pe + 4 <= length($buf) and substr($buf, $pe, 4) eq "PE\x00\x00";
  # A DOS program, or a PE file whose header is past what we read:
  # text files never hold NUL bytes
  return (substr($buf, 0, 64) =~ /\x00/) ? 1 : 0;
}

# ARJ main header: basic header size at 2 must be between 1 and 2600
sub _is_arj {
  my ($buf) = @_;
  return 0 if length($buf) < 4;
  my $size = unpack('v', substr($buf, 2, 2));
  return ($size > 0 and $size <= 2600) ? 1 : 0;
}

=item md_file_type_from_name($filename)

Returns the list of types that the extension of C<$filename> may contain,
or an empty list when the extension is unknown.  Trailing dots and spaces,
which Windows ignores, are removed first.

=cut

sub md_file_type_from_name {
  my ($ext, @types) = _ext_types(@_);
  return @types;
}

# Returns (extension, allowed types) or an empty list.
sub _ext_types {
  my ($name) = @_;
  return unless defined $name;
  $name = lc($name);
  $name =~ s/[.\s]+\z//;
  if ($name =~ /\.([^.\/\\]+\.[^.\/\\]+)\z/ and $ExtTypes{$1}) {
    return ($1, @{ $ExtTypes{$1} });
  }
  if ($name =~ /\.([^.\/\\]+)\z/ and $ExtTypes{$1}) {
    return ($1, @{ $ExtTypes{$1} });
  }
  return;
}

=item md_file_type_mismatch($path, $filename)

Compares the content of C<$path> with the extension of C<$filename>.  In
list context returns C<($extension, $real_type)> when the extension is
known, the content is recognised and it is not one of the types the
extension allows, and an empty list otherwise.  In scalar context returns
the real type, or 0.

Content that is not recognised never counts as a mismatch (for instance an
HTML page saved as F<.doc>).  A compressed tarball named F<.tar> is reported,
because its name does not describe it.

=cut

sub md_file_type_mismatch {
  my ($path, $filename) = @_;
  my ($ext, @allowed) = _ext_types($filename);
  my $real = @allowed ? md_file_type($path) : undef;
  if (!defined $real or grep { $_ eq $real } @allowed) {
    return wantarray ? () : 0;
  }
  return wantarray ? ($ext, $real) : $real;
}

=item md_file_type_dangerous($path, $filename, $regexp)

Returns the real type of C<$path> when it matches C<$regexp>
(case-insensitive, like C<re_match>) and the extension of C<$filename>
does not allow it, 0 otherwise.  C<$regexp> is matched against the type
names listed above, e.g.

  '^(exe|elf|lnk|one|chm|iso|rar|7z|zip|cab|arj|lzh|ace|gzip|bzip2|xz|zstd|tar)$'

for programs, shortcuts, disk images and archives.  Unlike
C<md_file_type_mismatch> this also catches unknown or missing extensions:
with the regexp above a ZIP archive named F<data.dat> or an executable named
F<report.pdf> are reported, an archive named F<x.zip> or F<x.docx> is not.
MSI installers are OLE2 files, like F<.doc> files, so they cannot be told
apart from a document by their content.

Without a regexp nothing is reported and an error is logged.

=cut

sub md_file_type_dangerous {
  my ($path, $filename, $regexp) = @_;
  if (!defined $regexp or $regexp eq '') {
    md_syslog('err', "md_file_type_dangerous called without a regexp");
    return 0;
  }
  my $real = md_file_type($path);
  return 0 unless defined $real and $real =~ /$regexp/i;
  my ($ext, @allowed) = _ext_types($filename);
  return 0 if grep { $_ eq $real } @allowed;
  return $real;
}

=item md_entity_file_type_mismatch($entity)

Like C<md_file_type_mismatch>, for a MIME entity: the file name is taken from
C<Content-Disposition: filename> and C<Content-Type: name> (a mismatch on
either one counts) and the content from the decoded body.  Logs the
mismatch with C<md_syslog>.

=cut

sub md_entity_file_type_mismatch {
  my ($entity) = @_;
  my ($path, @names) = _entity_path_and_names($entity);
  if (defined $path) {
    foreach my $name (@names) {
      my ($ext, $real) = md_file_type_mismatch($path, $name);
      next unless $real;
      md_syslog('info', "Attachment '$name' is named as .$ext but contains $real data");
      return wantarray ? ($ext, $real) : $real;
    }
  }
  return wantarray ? () : 0;
}

=item md_entity_file_type_dangerous($entity, $regexp)

Like C<md_file_type_dangerous>, for a MIME entity: returns the real type of
the part when it matches C<$regexp> and one of its file names does not
allow it.  A part without any file name is checked too.  Logs what it finds
with C<md_syslog>.

=cut

sub md_entity_file_type_dangerous {
  my ($entity, $regexp) = @_;
  if (!defined $regexp or $regexp eq '') {
    md_syslog('err', "md_entity_file_type_dangerous called without a regexp");
    return 0;
  }
  my ($path, @names) = _entity_path_and_names($entity);
  return 0 unless defined $path;
  @names = ('') unless @names;
  foreach my $name (@names) {
    my $real = md_file_type_dangerous($path, $name, $regexp);
    next unless $real;
    md_syslog('info', "Attachment '$name' contains $real data");
    return $real;
  }
  return 0;
}

sub _entity_path_and_names {
  my ($entity) = @_;
  return unless $entity and !$entity->is_multipart;
  my $bh = $entity->bodyhandle or return;
  my $path = $bh->path;
  return unless defined $path;

  my $head = $entity->head;
  my @names;
  foreach my $attr ('Content-Disposition.filename', 'Content-Type.name') {
    my $name = $head->mime_attr($attr);
    next unless defined $name and $name ne '';
    $name = decode_mimewords($name);
    push(@names, $name) unless grep { $_ eq $name } @names;
  }
  return ($path, @names);
}

=back

=head1 SEE ALSO

L<Mail::MIMEDefang::Utils>, L<mimedefang-filter(5)>

=cut

1;

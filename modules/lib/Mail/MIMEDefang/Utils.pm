#
# This program may be distributed under the terms of the GNU General
# Public License, Version 2.
#

=head1 NAME

Mail::MIMEDefang::Utils - Support methods used internally or by email filters

=head1 DESCRIPTION

Mail::MIMEDefang::Utils are a set of methods that can be called
from F<mimedefang-filter> or by other methods.

=head1 METHODS

=over 4

=cut

package Mail::MIMEDefang::Utils;

use strict;
use warnings;

use Carp;
use Encode qw(decode);
use MIME::Words qw(:all);

use Mail::MIMEDefang;
use Mail::MIMEDefang::MIME;
use Mail::MIMEDefang::RFC2822;

require Exporter;
our @ISA = qw(Exporter);
our @EXPORT = qw(time_str hour_str
                 synthesize_received_header copy_or_link
                 re_match re_match_ext re_match_in_rar_directory re_match_in_zip_directory
                 re_match_in_7zip_directory re_match_in_tgz_directory md_copy_orig_msg_to_work_dir_as_mbox_file
		 md_get_plain_text_body read_results
		 md_file_type md_file_type_from_name md_file_type_mismatch md_file_type_dangerous
		 md_entity_file_type_mismatch md_entity_file_type_dangerous);
our @EXPORT_OK = qw(md_init gen_mx_id);

=item time_str

Method that returns a string representing the current time.

=cut

#***********************************************************************
# %PROCEDURE: time_str
# %ARGUMENTS:
#  None
# %RETURNS:
#  The current time in the form: "YYYY-MM-DD-HH:mm:ss"
# %DESCRIPTION:
#  Returns a string representing the current time.
#***********************************************************************
sub time_str {
    my($sec, $min, $hour, $mday, $mon, $year, $junk);
    ($sec, $min, $hour, $mday, $mon, $year, $junk) = localtime(time());
    return sprintf("%04d-%02d-%02d-%02d.%02d.%02d",
                   $year + 1900, $mon+1, $mday, $hour, $min, $sec);
}

=item hour_str

Method that returns a string representing the current hour.

=cut

#***********************************************************************
# %PROCEDURE: hour_str
# %ARGUMENTS:
#  None
# %RETURNS:
#  The current time in the form: "YYYY-MM-DD-HH"
# %DESCRIPTION:
#  Returns a string representing the current time.
#***********************************************************************
sub hour_str {
    my($sec, $min, $hour, $mday, $mon, $year, $junk);
    ($sec, $min, $hour, $mday, $mon, $year, $junk) = localtime(time());
    return sprintf('%04d-%02d-%02d-%02d', $year+1900, $mon+1, $mday, $hour);
}

=item synthesize_received_header

Method that synthesizes a valid Received: header to reflect re-mailing.
Needed by Apache SpamAssassin to correctly parse email messages.

=cut

#***********************************************************************
# %PROCEDURE: synthesize_received_header
# %ARGUMENTS:
#  None
# %RETURNS:
#  A "Received:" header for current message
# %DESCRIPTION:
#  Synthesizes a valid Received: header to reflect re-mailing.
#***********************************************************************
sub synthesize_received_header {
    my($hdr);

    my($hn) = $SendmailMacros{"if_name"};
    my($auth) = $SendmailMacros{"auth_authen"};
    my($tls_version) = $SendmailMacros{"tls_version"};

    my $strdate = Mail::MIMEDefang::RFC2822::rfc2822_date($CachedTimezone);

    $hn = Mail::MIMEDefang::Net::get_host_name() unless (defined($hn) and ($hn ne ""));
    my $relay = $RealRelayHostname;
    if($relay eq "") {
      $relay = Mail::MIMEDefang::Net::get_ptr_record($RealRelayAddr);
    }
    if ((defined $relay) and ($relay ne "[$RealRelayAddr]")) {
      $hdr = "Received: from $Helo ($relay [$RealRelayAddr])\n";
    } else {
      $hdr = "Received: from $Helo ([$RealRelayAddr])\n";
    }
    if($auth) {
      $hdr .= "\tby $hn (envelope-sender $Sender) (MIMEDefang) with ESMTP";
      if($tls_version) {
        $hdr .= "S";
      }
      $hdr .= "A id $MsgID";
    } else {
      $hdr .= "\tby $hn (envelope-sender $Sender) (MIMEDefang) with ESMTP";
      if($tls_version) {
        $hdr .= "S";
      }
      $hdr .= " id $MsgID";
    }
    if ($#Recipients != 0) {
      $hdr .= "; ";
    } else {
      $hdr .= "\n\tfor " . $Recipients[0] . "; ";
    }

    $hdr .= $strdate . "\n";
    return $hdr;
}

=item copy_or_link

Method that copies a file if it fails to create an hard link
to the original file.

=cut

#***********************************************************************
# %PROCEDURE: copy_or_link
# %ARGUMENTS:
#  src -- source filename
#  dest -- destination filename
# %RETURNS:
#  1 on success; 0 on failure.
# %DESCRIPTION:
#  Copies a file: First, attempts to make a hard link.  If that fails,
#  reads the file and copies the data.
#***********************************************************************
sub copy_or_link {
    my($src, $dst) = @_;
    return 1 if link($src, $dst);

    # Link failed; do it the hard way
    my ($in,$out);
    open($in, "<", "$src") or return 0;
    if (!open($out, ">", "$dst")) {
        close($in);
        return 0;
    }
    my($n, $string);
    while (($n = read($in, $string, 4096)) > 0) {
        print $out $string;
    }
    close($in);
    close($out);
    return 1;
}

=item read_results

Method that extracts an array of command, key, values from RESULTS file,
needed for regression tests.

=cut

#***********************************************************************
# %PROCEDURE: read_results
# %ARGUMENTS:
# %RETURNS:
#  array of extracted from RESULTS file.
# %DESCRIPTION:
#  Extracts an array of command, key, values from RESULTS file,
#  needed for regression tests
#***********************************************************************
sub read_results
{
  my ($line, @res);
  my $fh = IO::File->new('./RESULTS', "r");
  while($line = <$fh>) {
    if($line =~ /([A-Z]{1})([A-Z-]+)\s([^\s]+)\s(.+)/i) {
        push(@res, [$1, $2, percent_decode($3), percent_decode($4)]);
    } elsif($line =~ /([A-Z]{1})([A-Z-]+)\s(.+)/i) {
        push(@res, [$1, $2, percent_decode($3)]);
    }
  }
  undef $fh;
  return @res;
}

=item re_match

Method that returns 1 if either Content-Disposition.filename or
Content-Type.name matches the regexp; 0 otherwise.

=cut

#***********************************************************************
# %PROCEDURE: re_match
# %ARGUMENTS:
#  entity -- a MIME entity
#  regexp -- a regular expression
# %RETURNS:
#  1 if either of Content-Disposition.filename or Content-Type.name
#  matches regexp; 0 otherwise.  Matching is
#  case-insensitive
# %DESCRIPTION:
#  A helper function for filter.
#***********************************************************************
sub re_match {
  my($entity, $regexp) = @_;
  my($head) = $entity->head;

  my($guess) = $head->mime_attr("Content-Disposition.filename");
  if (defined($guess)) {
	  $guess = decode_mimewords($guess);
	  return 1 if $guess =~ /$regexp/i;
  }

  $guess = $head->mime_attr("Content-Type.name");
  if (defined($guess)) {
	  $guess = decode_mimewords($guess);
	  return 1 if $guess =~ /$regexp/i;
  }

  return 0;
}

=item re_match_ext

Method that returns 1 if the EXTENSION part of either
Content-Disposition.filename or Content-Type.name matches regexp; 0 otherwise.

=cut

#***********************************************************************
# %PROCEDURE: re_match_ext
# %ARGUMENTS:
#  entity -- a MIME entity
#  regexp -- a regular expression
# %RETURNS:
#  1 if the EXTENSION part of either of Content-Disposition.filename or
#  Content-Type.name matches regexp; 0 otherwise.
#  Matching is case-insensitive.
# %DESCRIPTION:
#  A helper function for filter.
#***********************************************************************
sub re_match_ext {
  my($entity, $regexp) = @_;
  my($ext);
  my($head) = $entity->head;

  my($guess) = $head->mime_attr("Content-Disposition.filename");
  if (defined($guess)) {
	  $guess = decode_mimewords($guess);
	  return 1 if (($guess =~ /(\.[^.]*)$/) && ($1 =~ /$regexp/i));
  }

  $guess = $head->mime_attr("Content-Type.name");
  if (defined($guess)) {
	  $guess = decode_mimewords($guess);
	  return 1 if (($guess =~ /(\.[^.]*)$/) && ($1 =~ /$regexp/i));
  }

  return 0;
}

=item re_match_in_rar_directory

Method that returns 1 if the EXTENSION part of any file in the rar archive
matches regexp.
To enable the check $Features{'unrar'} should be enabled.

=cut

#***********************************************************************
# %PROCEDURE: re_match_in_rar_directory
# %ARGUMENTS:
#  fname -- name of RAR file
#  regexp -- a regular expression
# %RETURNS:
#  1 if the EXTENSION part of any file in the rar archive matches regexp
#  Matching is case-insensitive.
# %DESCRIPTION:
#  A helper function for filter.
#***********************************************************************
sub re_match_in_rar_directory {
  my($rarname, $regexp) = @_;
  my ($rf, $beginmark, $file);

  my @unrar_args = ("unrar", "l", "-c-", "-p-", "-idcdp", $rarname);

  unless ($Features{"unrar"}) {
	  md_syslog('err', "Attempted to use re_match_in_rar_directory, but unrar binary is not installed.");
	  return 0;
  }

  if ( -f $rarname ) {
    open(my $unrar_pipe, "-|", @unrar_args)
                        || croak "can't open @unrar_args|: $!";
    while(<$unrar_pipe>) {
      $rf = $_;
      if ( $beginmark and ( $rf !~ /^\-\-\-/ ) ) {
        $rf =~ /(?:[12]\d{3}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))\s(?:\d+\:\d+)\s+(.*)/;
        $file = $1;
        return 1 if ((defined $file) and ($file =~ /$regexp/i));
      }
      if ( $rf =~ /^\-\-\-/ ) {
        # The second separator closes the file list
        last if $beginmark;
        $beginmark = 1;
      }
    }
    close($unrar_pipe);
  }

  return 0;
}

=item re_match_in_7zip_directory

Method that returns 1 if the EXTENSION part of any file in the 7zip archive
matches regexp.
To enable the check $Features{'7zip'} should be enabled.

=cut

#***********************************************************************
# %PROCEDURE: re_match_in_7zip_directory
# %ARGUMENTS:
#  fname -- name of 7zip file
#  regexp -- a regular expression
# %RETURNS:
#  1 if the EXTENSION part of any file in the 7zip archive matches regexp
#  Matching is case-insensitive.
# %DESCRIPTION:
#  A helper function for filter.
#***********************************************************************
sub re_match_in_7zip_directory {
  my($zname, $regexp) = @_;
  my ($rf, $beginmark);

  unless ($Features{"7zip"}) {
          md_syslog('err', "Attempted to use re_match_in_7zip_directory, but 7zip binary is not installed.");
          return 0;
  }

  # A dummy password makes archives with encrypted headers fail instead of
  # prompting on stdin
  my @unz_args = ($Features{"7zip"}, "l", "-pX", "--", $zname);

  if ( -f $zname ) {
    open(my $unz_pipe, "-|", @unz_args)
                        || croak "can't open @unz_args|: $!";
    while(<$unz_pipe>) {
      $rf = $_;
      if ( $beginmark and ( $rf !~ /^\-\-\-/ ) ) {
        # Date Time Attr Size [Compressed] Name: in solid archives only
        # the first file of a block has a compressed size
        if ($rf =~ /^\S+\s+\S+\s+(\S{5})\s+\d+\s+(?:\d+\s+)?(.*)/) {
          my ($attr, $name) = ($1, $2);
          $name =~ s/\s+\z//;
          next if $attr =~ /^D/;
          return 1 if $name =~ /$regexp/i;
        }
      }
      if ( $rf =~ /^\-\-\-/ ) {
        # The second separator closes the file list
        last if $beginmark;
        $beginmark = 1;
      }
    }
    close($unz_pipe);
  }

  return 0;
}

=item re_match_in_tgz_directory

Method that returns 1 if the EXTENSION part of any file in the tgz archive
matches regexp.
Files with extensione .tar.gz, .tar.bz2 and .tbz are also checked.
To enable the check $Features{'tar'} should be enabled.

=cut

#***********************************************************************
# %PROCEDURE: re_match_in_tgz_directory
# %ARGUMENTS:
#  fname -- name of tgz file
#  regexp -- a regular expression
# %RETURNS:
#  1 if the EXTENSION part of any file in the tgz archive matches regexp
#  Matching is case-insensitive.
# %DESCRIPTION:
#  A helper function for filter.
#***********************************************************************
sub re_match_in_tgz_directory {
  my($zname, $regexp) = @_;
  my ($rf, $beginmark, $file);

  unless ($Features{"tar"}) {
          md_syslog('err', "Attempted to use re_match_in_tgz_directory, but tar binary is not installed.");
          return 0;
  }

  my @unz_args;
  if($zname =~ /\.(?:tar\.bz2|tbz)/) {
    @unz_args = ($Features{"tar"}, "jtvf", $zname);
  } elsif($zname =~ /\.(?:tar\.gz|tgz)/) {
    @unz_args = ($Features{"tar"}, "ztvf", $zname);
  } elsif($zname =~ /\.(?:tar\.lz)/) {
    @unz_args = ($Features{"tar"}, "--lzip", "tvf", $zname);
  } elsif($zname =~ /\.(?:tar\.zst)/) {
    @unz_args = ($Features{"tar"}, "--use-compress-program=unzstd", "tvf", $zname);
  } elsif($zname =~ /\.tar/) {
    @unz_args = ($Features{"tar"}, "tvf", $zname);
  } else {
    md_syslog('err', "Attempted to use re_match_in_tgz_directory, but filename $zname is not supported.");
    return 0;
  }

  if ( -f $zname ) {
    open(my $tar_pipe, "-|", @unz_args)
                        || croak "can't open @unz_args|: $!";
    while(<$tar_pipe>) {
      # tar -tv: filename is always the last field
      if (/\s(\S+)\s*$/) {
        $file = $1;
      } else {
        next;
      }
      return 1 if ((defined $file) and ($file =~ /$regexp/i));
    }
    close($tar_pipe);
  }

  return 0;
}

=item re_match_in_zip_directory

Method that returns 1 if the EXTENSION part of any file in the zip archive
matches regexp.
Like the other C<re_match_in_*_directory> methods it returns 0 when the
archive cannot be listed (corrupt, encrypted file names, missing tool), and
it does not look inside nested archives.

=cut

#***********************************************************************
# %PROCEDURE: re_match_in_zip_directory
# %ARGUMENTS:
#  fname -- name of ZIP file
#  regexp -- a regular expression
# %RETURNS:
#  1 if the EXTENSION part of any file in the zip archive matches regexp
#  Matching is case-insensitive.
# %DESCRIPTION:
#  A helper function for filter.
#***********************************************************************
sub dummy_zip_error_handler {} ;

sub md_init {
  local $@;
  # Detect optional modules needed to convert text/html parts to plain text.
  $Features{"HTML::FormatText"} = eval {
    require HTML::TreeBuilder;
    require HTML::FormatText;
    1;
  } ? 1 : 0;

  my ($tar_bin) = map { "$_/tar" } grep { -x "$_/tar" } split(/:/, $ENV{PATH} // '');
  $Features{"tar"} = $tar_bin // '';
  my ($zip_bin) = map { "$_/7za" } grep { -x "$_/7za" } split(/:/, $ENV{PATH} // '');
  $Features{"7zip"} = $zip_bin // '';
  my $use_zip = 0;
  if (!defined($Features{"Archive::Zip"}) or ($Features{"Archive::Zip"} eq 1)) {
    eval {
      require Archive::Zip;
    };
    if($@) {
      $use_zip = 0;
    } else {
      Archive::Zip->import(qw(:ERROR_CODES));
      $use_zip = 1;
    }
  }
  $Features{"Archive::Zip"} = $use_zip;
}

sub re_match_in_zip_directory {
  my($zipname, $regexp) = @_;
  unless ($Features{"Archive::Zip"}) {
	  md_syslog('err', "Attempted to use re_match_in_zip_directory, but Perl module Archive::Zip is not installed.");
	  return 0;
  }
  my $zip = Archive::Zip->new();

  # Prevent carping about errors
  Archive::Zip::setErrorHandler(\&dummy_zip_error_handler);
  if ($zip->read($zipname) == AZ_OK()) {
	  foreach my $member ($zip->members()) {
	    my $file = $member->fileName();
	    return 1 if ($file =~ /$regexp/i);
	  }
  }

  return 0;
}
use strict 'subs';

=item md_file_type, md_file_type_from_name, md_file_type_mismatch, md_file_type_dangerous

=item md_entity_file_type_mismatch, md_entity_file_type_dangerous

Methods that recognise a file from its content and compare it with its name,
to catch, for instance, a RAR archive sent as F<invoice.tar>.  They are
implemented in L<Mail::MIMEDefang::MIME::FileType>, which is loaded the first
time one of them is called; see that module for their arguments.  If the
module cannot be loaded they log an error and return "no opinion".

=cut

my $FileTypeLoaded;

# Compiles Mail::MIMEDefang::MIME::FileType the first time it is needed.
sub _load_filetype {
  return $FileTypeLoaded if defined $FileTypeLoaded;
  $FileTypeLoaded = eval { require Mail::MIMEDefang::MIME::FileType; 1 } ? 1 : 0;
  md_syslog('err', "Cannot load Mail::MIMEDefang::MIME::FileType: $@") unless $FileTypeLoaded;
  return $FileTypeLoaded;
}

sub md_file_type {
  return unless _load_filetype();
  goto &Mail::MIMEDefang::MIME::FileType::md_file_type;
}

sub md_file_type_from_name {
  return unless _load_filetype();
  goto &Mail::MIMEDefang::MIME::FileType::md_file_type_from_name;
}

sub md_file_type_mismatch {
  return (wantarray ? () : 0) unless _load_filetype();
  goto &Mail::MIMEDefang::MIME::FileType::md_file_type_mismatch;
}

sub md_file_type_dangerous {
  return 0 unless _load_filetype();
  goto &Mail::MIMEDefang::MIME::FileType::md_file_type_dangerous;
}

sub md_entity_file_type_mismatch {
  return (wantarray ? () : 0) unless _load_filetype();
  goto &Mail::MIMEDefang::MIME::FileType::md_entity_file_type_mismatch;
}

sub md_entity_file_type_dangerous {
  return 0 unless _load_filetype();
  goto &Mail::MIMEDefang::MIME::FileType::md_entity_file_type_dangerous;
}

=item md_copy_orig_msg_to_work_dir_as_mbox_file

Method that copies original INPUTMSG file into work directory for virus-scanning
as a valid mbox file.

=cut

#***********************************************************************
# %PROCEDURE: md_copy_orig_msg_to_work_dir_as_mbox_file
# %ARGUMENTS:
#  None
# %DESCRIPTION:
#  Copies original INPUTMSG file into work directory for virus-scanning
#  as a valid mbox file (adds the "From $Sender mumble..." stuff.)
# %RETURNS:
#  1 on success, 0 on failure.
#***********************************************************************
sub md_copy_orig_msg_to_work_dir_as_mbox_file {
  return if (!in_message_context("md_copy_orig_msg_to_work_dir_as_mbox_file"));

  my ($in, $out);
  open($in, "<", "INPUTMSG") or return 0;
  unless (open($out, ">", "Work/INPUTMBOX")) {
	  close($in);
	  return 0;
  }

  # Remove angle-brackets for From_ line
  my $s = $Sender;
  $s =~ s/^<//;
  $s =~ s/>$//;

  print $out "From $s " . Mail::MIMEDefang::RFC2822::rfc2822_date($CachedTimezone) . "\n";
  my($n, $string);
  while (($n = read($in, $string, 4096)) > 0) {
    print $out $string;
  }
  close($in);
  close($out);
  return 1;
}

=item gen_mx_id

Method that generates a random identifier used by MIMEDefang
to create temporary files.

=cut

#***********************************************************************
# %PROCEDURE: gen_mx_id
# %ARGUMENTS:
#  None
# %DESCRIPTION:
#  Generates a random identifier
# %RETURNS:
#  the random string.
#***********************************************************************
sub gen_mx_id {
  my @out;
  my $counter;

  # Our identifiers are in base-60
  use constant BASE => 60;
  # Our time-based identifier is 5 base-60 characters.
  use constant TIMESPAN => 60*60*60*60*60;
  # Our identifier is 7 chars long
  use constant MX_ID_LEN => 7;

  $counter++;
  my @char_map = split(//, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWX");
  my $time_part = time % TIMESPAN;

  for (my $i=4; $i>=0; $i--) {
    $out[$i] = $char_map[$time_part % BASE];
    $time_part /= BASE;
  }
  for (my $i=6; $i>=5; $i--) {
    $out[$i] = $char_map[$counter % BASE];
    $counter /= BASE;
  }
  $out[MX_ID_LEN - 1] = 0;
  return join('', @out);
}

=item md_get_plain_text_body

Method that walks a parsed MIME::Entity and returns a single plain-text
string suitable for use by other methods or by F<mimedefang-filter>.

=cut

#***********************************************************************
# %PROCEDURE: md_get_plain_text_body
# %ARGUMENTS:
#  entity -- a MIME entity
# %RETURNS:
#  A plain-text string extracted from the entity's first non-empty
#  text/plain part, or (if there is none, or it is only a short stub such
#  as "view this email in your browser", and HTML::TreeBuilder/
#  HTML::FormatText are installed) its text/html part converted to plain
#  text, with link targets kept.  Parts sent as attachments are skipped.
#  Returns '' if nothing is available.
# %DESCRIPTION:
#  A helper function for filter.
#***********************************************************************
sub md_get_plain_text_body {
  # Bytes of body text this sub will return before truncating.
  use constant MAX_PLAIN_TEXT_BODY_BYTES => 65536;
  # A text/plain part shorter than this (non-blank characters) loses to a
  # longer text/html alternative.
  use constant MIN_PLAIN_TEXT_CHARS => 200;

  my ($entity) = @_;
  return '' unless $entity;

  my (@plain, @html);
  _md_collect_text_parts($entity, \@plain, \@html);

  my $text;
  for my $part (@plain) {
    my $t = _md_part_to_text($part);
    if (defined $t && $t =~ /\S/) {
      $text = $t;
      last;
    }
  }
  if ($Features{"HTML::FormatText"} && @html
      && (!defined $text || _md_visible_length($text) < MIN_PLAIN_TEXT_CHARS)) {
    for my $part (@html) {
      my $t = _md_part_to_text($part);
      next unless defined $t && $t =~ /\S/;
      $text = $t if !defined $text || _md_visible_length($t) > _md_visible_length($text);
      last;
    }
  }
  return '' unless defined $text;

  if (length($text) > MAX_PLAIN_TEXT_BODY_BYTES) {
    $text = substr($text, 0, MAX_PLAIN_TEXT_BODY_BYTES);
  }
  return $text;
}

# Leaf text/plain and text/html parts in MIME order, leaving out
# attachments and the contents of PGP/MIME signed or encrypted parts.
sub _md_collect_text_parts {
  my ($entity, $plain, $html) = @_;
  my $type = lc($entity->head->mime_type || '');

  if ($entity->is_multipart) {
    return if $type eq 'multipart/signed' or $type eq 'multipart/encrypted';
    _md_collect_text_parts($_, $plain, $html) for $entity->parts;
    return;
  }
  my $disposition = lc($entity->head->mime_attr('content-disposition') || '');
  return if $disposition eq 'attachment';
  push @$plain, $entity if $type eq 'text/plain';
  push @$html,  $entity if $type eq 'text/html';
  return;
}

sub _md_visible_length {
  my ($text) = @_;
  (my $t = $text) =~ s/\s+//g;
  return length $t;
}

sub _md_part_to_text {
  my ($entity) = @_;
  return unless $entity;

  my $body = $entity->bodyhandle;
  return unless $body;

  my $raw = do {
    local $/;
    my $io = $body->open('r') or return;
    my $data = $io->getline // '';
    $data .= $_ // '' while defined($_ = $io->getline);
    $io->close;
    $data;
  };
  return unless length $raw;

  my $charset = lc($entity->head->mime_attr('content-type.charset') || 'us-ascii');
  my $decoded = eval { decode($charset, $raw, Encode::FB_DEFAULT) };
  $decoded = $raw if $@ || !defined $decoded;

  my $type = lc($entity->mime_type || '');
  if ($type eq 'text/html') {
    return unless $Features{"HTML::FormatText"};
    my $tree = HTML::TreeBuilder->new;
    $tree->parse($decoded);
    $tree->eof;
    # HTML::FormatText drops link targets: keep them after the link text,
    # where they are in text/plain bodies too.
    for my $link ($tree->look_down(_tag => 'a', href => qr{^\s*https?://}i)) {
      (my $href = $link->attr('href')) =~ s/^\s+|\s+$//g;
      $link->push_content(" <$href>");
    }
    my $formatter = HTML::FormatText->new(leftmargin => 0, rightmargin => 9999);
    my $plain = $formatter->format($tree);
    $tree->delete;
    return $plain;
  }

  return $decoded;
}

=back

=cut

1;

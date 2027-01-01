// CGI test fixture: declares a five-byte body and then writes about one
// megabyte more, far beyond what an anonymous pipe buffers. The script can
// only exit when the server keeps reading past the declared length.
program overrun;
{$MODE OBJFPC}
var
  i: Integer;
begin
  WriteLn('Content-type: text/plain');
  WriteLn('Content-Length: 5');
  WriteLn;
  Write('hello');
  for i := 1 to 16384 do
    WriteLn('overrun-filler-0123456789abcdef0123456789abcdef0123456789abcd');
end.

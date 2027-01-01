// CGI test fixture: writes about 12 megabytes with no Content-Length,
// more than the server accepts from a script. The server stops reading at
// its limit, so the script blocks on a full pipe unless it is terminated.
program bigout;
{$MODE OBJFPC}
var
  i: Integer;
begin
  WriteLn('Content-type: text/plain');
  WriteLn;
  for i := 1 to 200000 do
    WriteLn('bigout-filler-0123456789abcdef0123456789abcdef0123456789abcdef');
end.

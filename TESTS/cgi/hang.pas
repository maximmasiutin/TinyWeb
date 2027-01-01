// CGI test fixture: writes a complete response and then stays alive for
// a minute, far beyond the time limit of the test server.
program hang;
{$MODE OBJFPC}
uses
  SysUtils;
begin
  WriteLn('Content-type: text/plain');
  WriteLn;
  WriteLn('hang-body');
  Flush(Output);
  Sleep(60000);
end.

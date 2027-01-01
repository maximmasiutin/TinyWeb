// CGI test fixture: starts a copy of itself that inherits the three
// standard handles and sleeps for 20 seconds, then answers and exits. The
// copy keeps the server's pipes open after the script is gone.
program orphan;
{$MODE OBJFPC}
{$H+}
uses
  SysUtils, Windows;
const
  ChildFlag = 'TINYWEB_ORPHAN_CHILD';
var
  SI: TStartupInfo;
  PI: TProcessInformation;
  Cmd: AnsiString;
begin
  if SysUtils.GetEnvironmentVariable(ChildFlag) = '1' then
  begin
    Sleep(20000);
    Halt(0);
  end;
  Windows.SetEnvironmentVariable(ChildFlag, '1');
  FillChar(SI, SizeOf(SI), 0);
  SI.cb := SizeOf(SI);
  SI.dwFlags := STARTF_USESTDHANDLES;
  SI.hStdInput := GetStdHandle(STD_INPUT_HANDLE);
  SI.hStdOutput := GetStdHandle(STD_OUTPUT_HANDLE);
  SI.hStdError := GetStdHandle(STD_ERROR_HANDLE);
  FillChar(PI, SizeOf(PI), 0);
  Cmd := '"' + ParamStr(0) + '"';
  WriteLn('Content-type: text/plain');
  WriteLn;
  if CreateProcessA(nil, PAnsiChar(Cmd), nil, nil, True, 0, nil, nil, SI, PI) then
  begin
    CloseHandle(PI.hThread);
    CloseHandle(PI.hProcess);
    WriteLn('orphan-body');
  end
  else
    WriteLn('orphan-spawn-failed');
end.

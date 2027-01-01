// CGI test fixture: reads standard input up to the end of the stream,
// ignoring CONTENT_LENGTH, and reports the byte count. The script can only answer
// when the server closes its end of the input pipe after the request body.
program stdineof;
{$MODE OBJFPC}
uses
  SysUtils, Windows;
var
  total, got: Integer;
  buf: array[0..8191] of AnsiChar;
  h: THandle;
begin
  total := 0;
  h := GetStdHandle(STD_INPUT_HANDLE);
  repeat
    got := FileRead(h, buf, SizeOf(buf));
    if got > 0 then
      Inc(total, got);
  until got <= 0;
  WriteLn('Content-type: text/plain');
  WriteLn;
  WriteLn('stdineof-bytes=', total);
end.

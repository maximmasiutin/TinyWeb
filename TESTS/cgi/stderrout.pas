program stderrout;
{$H+}
uses
  SysUtils;

var
  Query, WebRoot: string;
  i: Integer;
begin
  Query := GetEnvironmentVariable('QUERY_STRING');
  WebRoot := ExtractFilePath(ExcludeTrailingPathDelimiter(
    ExtractFilePath(ParamStr(0))));
  if Query = 'mode=flood' then
  begin
    for i := 1 to 4096 do
      WriteLn(StdErr, 'stderrout-flood-0123456789abcdef');
  end
  else
    WriteLn(StdErr, 'stderrout-marker <b>&"''</b>');
  if Query = 'mode=ok' then
  begin
    WriteLn('Content-Type: text/plain');
    WriteLn;
    WriteLn('stderrout-body');
  end
  else if Query = 'mode=status' then
  begin
    WriteLn('Status: 404 Not Found');
    WriteLn;
  end
  else if Query = 'mode=markup' then
  begin
    WriteLn('Status: 404 <b>&"''</b>');
    WriteLn;
  end
  else if Query = 'mode=url' then
  begin
    WriteLn('Location: http://example.invalid/moved');
    WriteLn;
  end
  else if Query = 'mode=missing' then
  begin
    WriteLn('Location: ' + WebRoot + 'stderrout-missing.html');
    WriteLn;
  end;
end.

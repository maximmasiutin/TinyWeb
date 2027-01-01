//////////////////////////////////////////////////////////////////////////
//
// TinyWeb
// Copyright (C) 2021-2026 Maxim Masiutin
// Copyright (C) 2000-2017 RITLABS S.R.L.
// Copyright (C) 1997-2000 RIT Research Labs
//
// This program is free for commercial and non-commercial use as long as
// the following conditions are adhered to.
//
// Copyright remains RITLABS S.R.L., and as such any Copyright notices
// in the code are not to be removed. If this package is used in a
// product, RITLABS S.R.L. should be given attribution as the owner
// of the parts of the library used. This can be in the form of a textual
// message at program startup or in documentation (online or textual)
// provided with the package.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
// 1. Redistributions of source code must retain the copyright
// notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
// notice, this list of conditions and the following disclaimer in the
// documentation and/or other materials provided with the distribution.
// 3. All advertising materials mentioning features or use of this software
// must display the following acknowledgement:
// "Based on TinyWeb Server by RITLABS S.R.L.."
//
// THIS SOFTWARE IS PROVIDED BY RITLABS S.R.L. "AS IS" AND ANY EXPRESS
// OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR
// ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
// GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
// IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
// OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
// ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// The licence and distribution terms for any publicly available
// version or derivative of this code cannot be changed. i.e. this code
// cannot simply be copied and put under another distribution licence
// (including the GNU Public Licence).
//
//////////////////////////////////////////////////////////////////////////

{$I DEFINE.INC}
unit SrvMain;

interface

procedure ComeOn;

{ Pure parsing and escaping helpers, declared here so the unit-test program
  TESTS/unit/srvtest.dpr can reach them; exposing the declarations changes
  no behavior. }

function FileTimeToStr(AT: DWORD): AnsiString;
function StrToFileTime(AStr: AnsiString): DWORD;
function StripCRLF(const s: AnsiString): AnsiString;
function EscapeForLog(const s: AnsiString): AnsiString;
function HtmlEscape(const s: AnsiString): AnsiString;
function IsHeaderTChar(c: AnsiChar): Boolean;
function IsHexChar(c: AnsiChar): Boolean;
function HexNibble(c: AnsiChar): Integer;
function HasDangerousPercentEncoding(const s: AnsiString): Boolean;
function ParseHeaderLineStrict(const Line: AnsiString;
  var HeaderNameUpper, HeaderValue: AnsiString): Boolean;
{$IFDEF STRICT_CGI_PARAMS}
function IsQueryParamSafe(const s: AnsiString): Boolean;
{$ENDIF}
function EscapeShellParam(const s: AnsiString): AnsiString;

type
  // How MakeHeaders treats a CGI Location value; see ClassifyLocation.
  TLocationKind = (lkRefused, lkURL, lkFilePath);

function ClassifyLocation(const s: AnsiString): TLocationKind;
function IsReservedDeviceName(const AName: AnsiString): Boolean;
// CodePage 0 is CP_ACP, the code page of the ANSI file functions.
function LocalPathSpellingOK(const s: AnsiString; CodePage: Cardinal = 0): Boolean;
function ResolveWebRoot(const Arg: AnsiString): AnsiString;
function WebRootOnDrive(const Root: AnsiString): Boolean;
function _Adr2Int(const s: AnsiString): DWORD;
function Adr2Int(const s: AnsiString): Integer;

const
  // Longest time a CGI script may run, in seconds: the default, and the
  // largest value the TINYWEB_CGI_TIMEOUT environment variable may set.
  CCgiTimeoutDefaultSecs = 300;
  CCgiTimeoutMaxSecs = 86400;

function ParseCgiTimeoutSecs(const S: AnsiString): DWORD;
function MsLeft(StartTick, NowTick, TotalMs: DWORD): DWORD;

implementation

uses
{$IFDEF ODBC}
  OdbcAuth,
{$ENDIF}
  WinSock,
  Windows,
  Messages,
  xBase;

const

  ScriptsPath = 'cgi-bin';

  CHTTPServerThreadBufSize = $2000;

  CMaxHeaderLineLength = 8192;   // CVE-2024-34199: Max 8KB per request line
  CMaxTotalHeaderSize = 65536;   // CVE-2024-34199: Max 64KB total headers

  // Unbounded Content-Length Memory Exhaustion DoS Prevention
  CMaxEntityBodySize = 10485760; // Max 10MB per request payload

  // Slowloris / Thread Exhaustion DoS Prevention
  CMaxConnections = 512;        // Max concurrent connections
  CConnectionTimeoutSecs = 30;  // Max 30 seconds wait for HTTP request

  CMaxCgiStdErrSize = 8192;

  // Shortest time the pipe threads get to finish after a CGI script has
  // exited on its own.
  CCgiPipeGraceMs = 5000;

  // Buffer size for FindExecutable API result path.
  // Windows supports long paths beyond MAX_PATH (260), so we use 1000.
  CMaxExecutablePathLength = 1000;

  // Maximum valid HTTP status code. RFC 9110 defines codes 100-599,
  // but we allow up to 999 for future extensions.
  CMaxHttpStatusCode = 1000;

  // Buffer size for Windows registry class name queries.
  // Accommodates long registry key class names.
  CRegistryClassBufferSize = 1000;

  // Sleep interval in milliseconds during server shutdown.
  // Allows pending socket operations to complete gracefully.
  CShutdownSleepMs = 1000;

  MaxStatusCodeIdx = 36;

  StatusCodes: array [0 .. MaxStatusCodeIdx] of record Code: Integer; Msg: AnsiString end = (
    (Code: 100; Msg: 'Continue'),
    (Code: 101; Msg: 'Switching Protocols'),
    (Code: 200; Msg: 'OK'),
    (Code: 201; Msg: 'Created'),
    (Code: 202; Msg: 'Accepted'),
    (Code: 203; Msg: 'Non-Authoritative Information'),
    (Code: 204; Msg: 'No Content'),
    (Code: 205; Msg: 'Reset Content'),
    (Code: 206; Msg: 'Partial Content'),
    (Code: 300; Msg: 'Multiple Choices'),
    (Code: 301; Msg: 'Moved Permanently'),
    (Code: 302; Msg: 'Moved Temporarily'),
    (Code: 303; Msg: 'See Other'),
    (Code: 304; Msg: 'Not Modified'),
    (Code: 305; Msg: 'Use Proxy'),
    (Code: 400; Msg: 'Bad Request'),
    (Code: 401; Msg: 'Unauthorized'),
    (Code: 402; Msg: 'Payment Required'),
    (Code: 403; Msg: 'Forbidden'),
    (Code: 404; Msg: 'Not Found'),
    (Code: 405; Msg: 'Method Not Allowed'),
    (Code: 406; Msg: 'Not Acceptable'),
    (Code: 407; Msg: 'Proxy Authentication Required'),
    (Code: 408; Msg: 'Request Time-out'),
    (Code: 409; Msg: 'Conflict'),
    (Code: 410; Msg: 'Gone'),
    (Code: 411; Msg: 'Length Required'),
    (Code: 412; Msg: 'Precondition Failed'),
    (Code: 413; Msg: 'Request Entity Too Large'),
    (Code: 414; Msg: 'Request-URI Too Large'),
    (Code: 415; Msg: 'Unsupported Media Type'),
    (Code: 500; Msg: 'Internal Server Error'),
    (Code: 501; Msg: 'Not Implemented'),
    (Code: 502; Msg: 'Bad Gateway'),
    (Code: 503; Msg: 'Service Unavailable'),
    (Code: 504; Msg: 'Gateway Time-out'),
    (Code: 505; Msg: 'HTTP Version not supported')
  );

type
  TEntityHeader = class;
  TCollector = class;

  TAbstractHttpResponseData = class
  end;

  THttpResponseDataFileHandle = class(TAbstractHttpResponseData)
    FHandle: THandle;
    constructor Create(AHandle: THandle);
  end;

  THttpResponseDataEntity = class(TAbstractHttpResponseData)
    FEntityHeader: TEntityHeader;
    constructor Create(AEntityHeader: TEntityHeader);
  end;

  THttpResponseErrorCode = class(TAbstractHttpResponseData)
    FErrorCode: Integer;
    constructor Create(AErrorCode: Integer);
  end;

  PHTTPServerThreadBuffer = ^THTTPServerThreadBuffer;
  THTTPServerThreadBuffer = array [0 .. CHTTPServerThreadBufSize - 1]
    of AnsiChar;

  TPipeReadStdThread = class(TThread)
    Error: Boolean;
    HPipe: DWORD;
    Buffer: PHTTPServerThreadBuffer;
    EntityHeader: TEntityHeader;
    Collector: TCollector;
    procedure Execute; override;
  end;

  TPipeWriteStdThread = class(TThread)
    HPipe: DWORD;
    s: AnsiString;
    procedure Execute; override;
  end;

  TPipeReadErrThread = class(TThread)
    HPipe: DWORD;
    s: AnsiString;
    procedure Execute; override;
  end;

  TContentType = class
    ContentType, Extension: AnsiString;
  end;

  TContentTypeColl = class(TSortedColl)
    function Compare(Key1, Key2: Pointer): Int64; override;
    function KeyOf(Item: Pointer): Pointer; override;
  end;

  THTTPData = class;

  THTTPServerThread = class(TThread)
    RemoteHost, RemoteAddr: AnsiString;
    Buffer: THTTPServerThreadBuffer;
    Socket: TSocket;
    constructor Create;
    procedure PrepareResponse(d: THTTPData);
    procedure Execute; override;
    destructor Destroy; override;
  end;

  TGeneralHeader = class
    CacheControl, // Section 14.9
    Connection, // Section 14.10
    Date, // Section 14.19
    Pragma, // Section 14.32
    TransferEncoding, // Section 14.40
    Upgrade, // Section 14.41
    Via: AnsiString; // Section 14.44
    Conflict: Boolean;
    function Filter(const z, s: AnsiString): Boolean;
    function OutString: AnsiString;
  end;

  TResponseHeader = class
    Age, // Section 14.6
    Location, // Section 14.30
    ProxyAuthenticate, // Section 14.33
    Public_, // Section 14.35
    RetryAfter, // Section 14.38
    Server, // Section 14.39
    Vary, // Section 14.43
    Warning, // Section 14.45
    WWWAuthenticate // Section 14.46
      : AnsiString;
    IsNormalAuthenticateAfterEmptyUsernamePassword: Boolean;
    function OutString: AnsiString;
  end;

  TRequestHeader = class
    Accept, // Section 14.1
    AcceptCharset, // Section 14.2
    AcceptEncoding, // Section 14.3
    AcceptLanguage, // Section 14.4
    Authorization, // Section 14.8
    From, // Section 14.22
    Host, // Section 14.23
    IfModifiedSince, // Section 14.24
    IfMatch, // Section 14.25
    IfNoneMatch, // Section 14.26
    IfRange, // Section 14.27
    IfUnmodifiedSince, // Section 14.28
    MaxForwards, // Section 14.31
    ProxyAuthorization, // Section 14.34
    Range, // Section 14.36
    Referer, // Section 14.37
    UserAgent, // Section 14.42
    Cookie: AnsiString; // rfc-2109
    function Filter(const z, s: AnsiString): Boolean;
  end;

  TCollector = class
  private
    Parsed: Boolean;
    Lines: TStringColl;
    CollectStr: AnsiString;
    CollectLen: Integer;
    ContentLength: Integer;
  public
    EntityBody: AnsiString;
    GotEntityBody, CollectEntityBody: Boolean;
    function Collect(var Buf: THTTPServerThreadBuffer; j: Integer): Boolean;
    constructor Create;
    destructor Destroy; override;
    function GetNextLine: AnsiString;
    function LineAvail: Boolean;
    procedure SetContentLength(i: Integer);
  end;

  TEntityHeader = class
    Allow, // Section 14.7
    ContentBase, // Section 14.11
    ContentEncoding, // Section 14.12
    ContentLanguage, // Section 14.13
    ContentLength, // Section 14.14
    ContentLocation, // Section 14.15
    ContentMD5, // Section 14.16
    ContentRange, // Section 14.17
    ContentType, // Section 14.18
    ETag, // Section 14.20
    Expires, // Section 14.21
    LastModified, // Section 14.29
    { These are two headers for file download by CGI }
    AcceptRanges, // Section 14.5
    ContentDisposition, // Section 15.10
    EntityBody: AnsiString;
    EntityLength: Integer;
    SetCookie, CGIStatus, CGILocation: AnsiString;
    Conflict: Boolean;
    // Distinguishes an absent Content-Length header from a present one
    // whose value is empty: both leave ContentLength = '', and only a
    // truly absent header may fall back to a body-derived length.
    HasContentLength: Boolean;
    function Filter(const z, s: AnsiString): Boolean;
    procedure CopyEntityBody(Collector: TCollector);
    function OutString: AnsiString;
  end;

  THTTPData = class
    RequestCollector: TCollector;
    FileNfo: TFileINfo;

    FHandle: THandle;
    StatusCode, HTTPVersionHi, HTTPVersionLo: Integer;

    TransferFile, ReportError, KeepAliveInRequest, KeepAliveInReply: Boolean;

    ErrorMsg, Method, RequestURI, HTTPVersion, AuthUser, AuthPassword, AuthType,
      URIPath, URIParams, URIQuery, URIQueryParam: AnsiString;

    ResponseObjective: TAbstractHttpResponseData;

    RequestGeneralHeader: TGeneralHeader;
    RequestRequestHeader: TRequestHeader;
    RequestEntityHeader: TEntityHeader;

    ResponseGeneralHeader: TGeneralHeader;
    ResponseResponseHeader: TResponseHeader;
    ResponseEntityHeader: TEntityHeader;

    constructor Create;
    destructor Destroy; override;

  end;

var
  ContentTypes: TContentTypeColl;
  ParamStr1: AnsiString;

  // Serializes the creation of CGI pipes and processes; see ExecuteScript.
  CgiSpawnCS: TRTLCriticalSection;
  CgiTimeoutMs: DWORD = CCgiTimeoutDefaultSecs * 1000;

{$IFDEF LOGGING}
  FAccessLog, FAgentLog, FErrorLog, FRefererLog: AnsiString;
  CSAccessLog, CSAgentLog, CSErrorLog, CSRefererLog: TRTLCriticalSection;
  HAccessLog, HAgentLog, HErrorLog, HRefererLog: THandle;
  AccessLogFlusher, AgentLogFlusher, ErrorLogFlusher, RefererLogFlusher: TFileFlusherThread;
{$ENDIF}

function FileTimeToStr(AT: DWORD): AnsiString;
const
  wkday: array [0 .. 6] of AnsiString = ('Sun', 'Mon', 'Tue', 'Wed', 'Thu',
    'Fri', 'Sat');
var
  d: TSystemTime;
  T: TFileTime;
begin
  uCvtSetFileTime(AT, T.dwLowDateTime, T.dwHighDateTime);
  if FileTimeToSystemTime(T, d) then
  begin
    Result := wkday[d.wDayOfWeek] + ', ' + ItoSz(d.wDay, 2) + ' ' +
      MonthE(d.wMonth) + ' ' + ItoS(d.wYear) + ' ' + ItoSz(d.wHour, 2) + ':' +
      ItoSz(d.wMinute, 2) + ':' + ItoSz(d.wSecond, 2) + ' GMT';
  end else
  begin
    Result := '';
  end;
end;

function StrToFileTime(AStr: AnsiString): DWORD;
const
  CPatterns: AnsiString =
    #1'JAN'#1'FEB'#1'MAR'#1'APR'#1'MAY'#1'JUN'#1'JUL'#1'AUG'#1'SEP'#1'OCT'#1'NOV'#1'DEC'#1;
var
  d: TSystemTime;
  T: TFileTime;
  s, z, LSubstring: AnsiString;
  v: DWORD;
begin
  Result := INVALID_FILE_TIME;
  Clear(d, SizeOf(d));
  s := AStr;
  z := '';
  GetWrd(s, z, ' ');
  GetWrdD(s, z);
  v := Vl(z);
  if v = INVALID_VALUE then
    Exit;
  d.wDay := v;
  // The month word must be read before LSubstring is built from z;
  // v1.95..v2.05 built it from the day digits still in z, so the month
  // lookup always failed and If-Modified-Since never produced 304.
  GetWrdA(s, z);
  LSubstring := #1 + UpperCase(z) + #1;
  d.wMonth := Pos(LSubstring, CPatterns);
  if d.wMonth = 0 then
    Exit;
  d.wMonth := (d.wMonth + 3) div 4;
  GetWrdD(s, z);
  v := Vl(z);
  if v = INVALID_VALUE then
    Exit;
  d.wYear := v;
  if d.wYear < 200 then
  begin
    if d.wYear < 50 then
      Inc(d.wYear, 2000)
    else
      Inc(d.wYear, 1900);
  end;
  GetWrdD(s, z);
  v := Vl(z);
  if v = INVALID_VALUE then
    Exit;
  d.wHour := v;
  GetWrdD(s, z);
  v := Vl(z);
  if v = INVALID_VALUE then
    Exit;
  d.wMinute := v;
  GetWrdD(s, z);
  v := Vl(z);
  if v = INVALID_VALUE then
    Exit;
  d.wSecond := v;
  Clear(T, SizeOf(T));
  if not SystemTimeToFileTime(d, T) then
    Exit;
  Result := uCvtGetFileTime(T.dwLowDateTime, T.dwHighDateTime);
end;

// 'Sunday, 17-May-98 18:44:23 GMT; length=4956'

constructor THTTPServerThread.Create;
begin
  inherited Create(True);
end;

destructor THTTPServerThread.Destroy;
begin
  FreeObject(Socket);
  inherited Destroy;
end;

function TGeneralHeader.Filter(const z, s: AnsiString): Boolean;
begin
  Result := True;
  if z = 'CACHE-CONTROL' then
    CacheControl := s
  else if z = 'CONNECTION' then // Section 14.9
    Connection := s
  else if z = 'DATE' then // Section 14.10
    Date := s
  else if z = 'PRAGMA' then // Section 14.19
    Pragma := s
  else if z = 'TRANSFER-ENCODING' then // Section 14.32
  begin
    if TransferEncoding <> '' then Conflict := True;
    TransferEncoding := s;
  end
  else if z = 'UPGRADE' then // Section 14.40
    Upgrade := s
  else if z = 'VIA' then // Section 14.41
    Via := s
  else
    Result := False; // Section 14.44
end;

function TRequestHeader.Filter(const z, s: AnsiString): Boolean;
begin
  Result := True;
  if z = 'ACCEPT' then
    Accept := s
  else if z = 'ACCEPT-CHARSET' then // Section 14.1
    AcceptCharset := s
  else if z = 'ACCEPT-ENCODING' then // Section 14.2
    AcceptEncoding := s
  else if z = 'ACCEPT-LANGUAGE' then // Section 14.3
    AcceptLanguage := s
  else if z = 'AUTHORIZATION' then // Section 14.4
    Authorization := s
  else if z = 'FROM' then // Section 14.8
    From := s
  else if z = 'HOST' then // Section 14.22
    Host := s
  else if z = 'IF-MODIFIED-SINCE' then // Section 14.23
    IfModifiedSince := s
  else if z = 'IF-MATCH' then // Section 14.24
    IfMatch := s
  else if z = 'IF-NONE-MATCH' then // Section 14.25
    IfNoneMatch := s
  else if z = 'IF-RANGE' then // Section 14.26
    IfRange := s
  else if z = 'IF-UNMODIFIED-SINCE' then // Section 14.27
    IfUnmodifiedSince := s
  else if z = 'MAX-FORWARDS' then // Section 14.28
    MaxForwards := s
  else if z = 'PROXY-AUTHORIZATION' then // Section 14.31
    ProxyAuthorization := s
  else if z = 'RANGE' then // Section 14.34
    Range := s
  else if z = 'REFERER' then // Section 14.36
    Referer := s
  else if z = 'USER-AGENT' then // Section 14.37
    UserAgent := s
  else if z = 'COOKIE' then // Section 14.42
    Cookie := s
  else
    Result := False;
end;

procedure Add(var s, z: AnsiString; const a: AnsiString);
begin
  if z <> '' then
    s := s + a + ': ' + z + #13#10;
end;

function TResponseHeader.OutString: AnsiString;
var
  s: AnsiString;
begin
  s := '';
  Add(s, Age, 'Age'); // Section 14.6
  Add(s, Location, 'Location'); // Section 14.30
  Add(s, ProxyAuthenticate, 'Proxy-Authenticate'); // Section 14.33
  Add(s, Public_, 'Public'); // Section 14.35
  Add(s, RetryAfter, 'Retry-After'); // Section 14.38
  Add(s, Server, 'Server'); // Section 14.39
  Add(s, Vary, 'Vary'); // Section 14.43
  Add(s, Warning, 'Warning'); // Section 14.45
  Add(s, WWWAuthenticate, 'WWW-Authenticate'); // Section 14.46
  Result := s;
end;

function TEntityHeader.OutString: AnsiString;
var
  s: AnsiString;
begin
  s := '';
  Add(s, Allow, 'Allow'); // Section 14.7
  Add(s, ContentBase, 'Content-Base'); // Section 14.11
  Add(s, ContentEncoding, 'Content-Encoding'); // Section 14.12
  Add(s, ContentLanguage, 'Content-Language'); // Section 14.13
  Add(s, ContentLength, 'Content-Length'); // Section 14.14
  Add(s, ContentLocation, 'Content-Location'); // Section 14.15
  Add(s, ContentMD5, 'Content-MD5'); // Section 14.16
  Add(s, ContentRange, 'Content-Range'); // Section 14.17
  Add(s, ContentType, 'Content-Type'); // Section 14.18
  Add(s, ETag, 'ETag'); // Section 14.20
  Add(s, Expires, 'Expires'); // Section 14.21
  Add(s, LastModified, 'Last-Modified'); // Section 14.29
  { These are two headers for file download by CGI }
  Add(s, AcceptRanges, 'Accept-Ranges'); // Section 14.5
  Add(s, ContentDisposition, 'Content-Disposition'); // Section 15.10
  Add(s, SetCookie, 'Set-Cookie');
  Result := s;
end;

function TGeneralHeader.OutString: AnsiString;
var
  s: AnsiString;
begin
  s := '';
  Add(s, CacheControl, 'Cache-Control'); // Section 14.9
  Add(s, Connection, 'Connection'); // Section 14.10
  Add(s, Date, 'Date'); // Section 14.19
  Add(s, Pragma, 'Pragma'); // Section 14.32
  Add(s, TransferEncoding, 'Transfer-Encoding'); // Section 14.40
  Add(s, Upgrade, 'Upgrade'); // Section 14.41
  Add(s, Via, 'Via'); // Section 14.44
  Result := s;
end;

procedure TEntityHeader.CopyEntityBody(Collector: TCollector);
begin
  EntityLength := Collector.ContentLength;
  ContentLength := ItoS(Collector.ContentLength);
  EntityBody := Copy(Collector.EntityBody, 1, EntityLength);
end;

function TEntityHeader.Filter(const z, s: AnsiString): Boolean;
begin
  Result := True;
  if z = 'ALLOW' then
    Allow := s
  else if z = 'CONTENT-BASE' then // 14.7
    ContentBase := s
  else if z = 'CONTENT-ENCODING' then // 14.11
    ContentEncoding := s
  else if z = 'CONTENT-LANGUAGE' then // 14.12
    ContentLanguage := s
  else if z = 'CONTENT-LENGTH' then // 14.13
  begin
    if HasContentLength then Conflict := True;
    HasContentLength := True;
    ContentLength := s;
  end
  else if z = 'CONTENT-LOCATION' then // 14.14
    ContentLocation := s
  else if z = 'CONTENT-MD5' then // 14.15
    ContentMD5 := s
  else if z = 'CONTENT-RANGE' then // 14.16
    ContentRange := s
  else if z = 'CONTENT-TYPE' then // 14.17
    ContentType := s
  else if z = 'ETAG' then // 14.18
    ETag := s
  else if z = 'EXPIRES' then // 14.20
    Expires := s
  else if z = 'LAST-MODIFIED' then // 14.21
    LastModified := s
  else if z = 'ACCEPT-RANGES' then // 14.29 { These are two headers for file download by CGI }
    AcceptRanges := s
  else if z = 'CONTENT-DISPOSITION' then // 14.5
    ContentDisposition := s
  else if z = 'STATUS' then // 15.10
    CGIStatus := s
  else if z = 'LOCATION' then
    CGILocation := s
  else if z = 'SET-COOKIE' then
    SetCookie := s
  else
    Result := False;
end;

constructor THTTPData.Create;
begin
  inherited Create;
  RequestCollector := TCollector.Create;
  RequestGeneralHeader := TGeneralHeader.Create;
  RequestRequestHeader := TRequestHeader.Create;
  RequestEntityHeader := TEntityHeader.Create;
end;

destructor THTTPData.Destroy;
begin
  FreeObject(RequestCollector);
  FreeObject(RequestGeneralHeader);
  FreeObject(RequestRequestHeader);
  FreeObject(RequestEntityHeader);
  FreeObject(ResponseGeneralHeader);
  FreeObject(ResponseResponseHeader);
  FreeObject(ResponseEntityHeader);
  ZeroHandle(FHandle);
  inherited Destroy;
end;

procedure TCollector.SetContentLength(i: Integer);
begin
  ContentLength := i;
  GotEntityBody := ContentLength <= Length(EntityBody);
end;

function TCollector.LineAvail: Boolean;
begin
  Result := Lines.Count > 0;
end;

function TCollector.GetNextLine: AnsiString;
begin
  Result := Lines[0];
  Lines.AtFree(0);
end;

function TCollector.Collect(var Buf: THTTPServerThreadBuffer;
  j: Integer): Boolean;
var
  i, l, TotalSize: Integer;
begin
  Result := True;
  if not CollectEntityBody then
  begin
    l := Length(CollectStr);
    // CVE-2024-34199: Calculate total header size to prevent heap overflow
    // Sum all previously parsed lines plus current line being collected
    TotalSize := 0;
    for i := 0 to Lines.Count - 1 do
      Inc(TotalSize, Length(Lines[i]));
    Inc(TotalSize, CollectLen);

    for i := 0 to j - 1 do
    begin
      // CVE-2024-34199: Check for excessive line length
      if CollectLen >= CMaxHeaderLineLength then
      begin
        Result := False;
        Exit;
      end;
      // CVE-2024-34199: Check for excessive total header size
      if TotalSize >= CMaxTotalHeaderSize then
      begin
        Result := False;
        Exit;
      end;

      if l <= CollectLen then
      begin
        Inc(l, j + 100);
        // CVE-2024-34199: Cap allocation at max line length
        if l > CMaxHeaderLineLength then
          l := CMaxHeaderLineLength;
        SetLength(CollectStr, l);
      end;
      Inc(CollectLen);
      Inc(TotalSize);
      CollectStr[CollectLen] := Buf[i];
      if (CollectLen >= 2) and (CollectStr[CollectLen] = #10) and
        (CollectStr[CollectLen - 1] = #13) then
      begin
        if CollectLen = 2 then
        begin
          CollectEntityBody := True;
          j := j - (i + 1);
          if j > 0 then
            Move(Buf[i + 1], Buf[0], j);
          Break;
        end
        else
        begin
          Lines.Add(Copy(CollectStr, 1, CollectLen - 2));
          CollectLen := 0;
        end;
      end;
    end;
  end;

  if CollectEntityBody then
  begin
    // Check if ContentLength exceeds CMaxEntityBodySize
    if ContentLength > CMaxEntityBodySize then
    begin
      Result := False;
      Exit;
    end;

    // Also guard against accumulating too much data if ContentLength wasn't provided but data stream is large
    if Length(EntityBody) + j > CMaxEntityBodySize then
    begin
      Result := False;
      Exit;
    end;

    if j > 0 then
    begin
      i := Length(EntityBody);
      SetLength(EntityBody, i + j);
      Move(Buf, EntityBody[i + 1], j);
    end;
    GotEntityBody := ContentLength <= Length(EntityBody);
  end;
  Result := True;
end;

constructor TCollector.Create;
begin
  inherited Create;
  Lines := TStringColl.Create;
  // Lines.LongString;
end;

destructor TCollector.Destroy;
begin
  FreeObject(Lines);
  inherited Destroy;
end;

procedure TPipeWriteStdThread.Execute;
var
  j: DWORD;
  slen: Integer;
begin
  slen := Length(s);
  j := 0;
  if slen > 0 then
    WriteFile(HPipe, s[1], slen, j, nil);
  // The script may read its input up to the end of the stream, so the
  // write end is closed as soon as the body is written, not when the
  // script exits.
  CloseHandle(HPipe);
end;

function DoCollect(Collector: TCollector; EntityHeader: TEntityHeader;
  j: Integer; var Buffer: THTTPServerThreadBuffer): Boolean;
var
  s, z: AnsiString;
  val: Integer;
begin
  Result := True;
  if not Collector.Collect(Buffer, j) then
    Result := False
  else if Collector.CollectEntityBody then
    if not Collector.Parsed then
    begin
      Collector.Parsed := True;
      while Collector.LineAvail do
      begin
        s := Collector.GetNextLine;
        if Length(s) < 4 then
        begin
          Result := False;
          Break
        end
        else
        begin
          z := '';
          GetWrdStrictUC(s, z);
          Delete(z, Length(z), 1);
          if not EntityHeader.Filter(z, s) then
          begin
            // New Feature !!!
          end;
        end;
      end;

      if EntityHeader.Conflict then
      begin
        // RFC 9110: duplicated Content-Length in the CGI response; the
        // response is discarded and the client receives 500.
        Result := False;
        Exit;
      end;

      // RFC 3875 Section 6.3: a CGI response need not carry Content-Length,
      // and only a truly absent header may fall back to the body-derived
      // length (val stays 0; ExecuteScript derives it later). A present
      // value, including a present empty one, must parse: _Val rejects
      // the empty string, and the failure surfaces to the client as 500.
      val := 0;
      if EntityHeader.HasContentLength and
        (not _Val(EntityHeader.ContentLength, val)) then
      begin
        Result := False;
        Exit;
      end;
      Collector.SetContentLength(val);
    end;
end;

procedure TPipeReadErrThread.Execute;
var
  ss: ShortString;
  j: DWORD;
begin
  repeat
    j := 0;
    FillChar(ss, SizeOf(ss), 0);
    if (not ReadFile(HPipe, ss[1], 250, j, nil)) or (j = 0) then
      Break;
    ss[0] := AnsiChar(j);
    if Length(s) < CMaxCgiStdErrSize then
      s := s + Copy(ss, 1, CMaxCgiStdErrSize - Length(s));
  until Terminated;
end;

procedure TPipeReadStdThread.Execute;
var
  j: DWORD;
  Discard: Boolean;
begin
  Discard := False;
  repeat
    j := 0;
    if (not ReadFile(HPipe, Buffer^, CHTTPServerThreadBufSize, j, nil)) or
      (j = 0) then
      Break;
    // Output past a complete Content-Length body is read and dropped. If
    // nobody read it, a script that writes more than it declared would
    // block on a full pipe and never exit.
    if not Discard then
    begin
      Error := not DoCollect(Collector, EntityHeader, j, Buffer^);
      if Error then
        Break;
      Discard := (Collector.ContentLength > 0) and (Collector.GotEntityBody);
    end;
  until Terminated;
end;

function StripCRLF(const s: AnsiString): AnsiString;
var
  i, j, len: Integer;
begin
  len := Length(s);
  SetLength(Result, len);
  j := 0;
  for i := 1 to len do
  begin
    if (s[i] <> #13) and (s[i] <> #10) then
    begin
      Inc(j);
      Result[j] := s[i];
    end;
  end;
  SetLength(Result, j);
end;

// Escape control bytes (0..31, 127), the literal '#', the double-quote, and
// the backslash for safe log emission. Prohibited bytes become "#XX" where
// XX is the byte value as exactly two uppercase hex digits, making the
// encoding self-delimiting and uniquely decodable. Double-quote is escaped
// because AddAccessLog wraps the request line in '"..."', so an unescaped
// quote in a decoded URI would corrupt log parsing. Backslash is escaped to
// keep the encoding compatible with CLF log parsers that treat '\"' as an
// escaped quote.
function EscapeForLog(const s: AnsiString): AnsiString;
const
  HexDigits: array[0..15] of AnsiChar = '0123456789ABCDEF';
var
  i, c, len, outLen, j: Integer;
begin
  len := Length(s);
  outLen := 0;
  for i := 1 to len do
  begin
    c := Ord(s[i]);
    if (c < 32) or (c = 127) or (s[i] = '#') or (s[i] = '"') or (s[i] = '\') then
      Inc(outLen, 3)
    else
      Inc(outLen);
  end;
  SetLength(Result, outLen);
  j := 0;
  for i := 1 to len do
  begin
    c := Ord(s[i]);
    if (c < 32) or (c = 127) or (s[i] = '#') or (s[i] = '"') or (s[i] = '\') then
    begin
      Result[j + 1] := '#';
      Result[j + 2] := HexDigits[(c shr 4) and $0F];
      Result[j + 3] := HexDigits[c and $0F];
      Inc(j, 3);
    end
    else
    begin
      Result[j + 1] := s[i];
      Inc(j);
    end;
  end;
end;

function HtmlEscape(const s: AnsiString): AnsiString;

  function Entity(c: AnsiChar): ShortString;
  begin
    case c of
      '&': Result := '&amp;';
      '<': Result := '&lt;';
      '>': Result := '&gt;';
      '"': Result := '&quot;';
      '''': Result := '&#39;';
    else
      Result := c;
    end;
  end;

var
  i, j, len, outLen: Integer;
  e: ShortString;
begin
  len := Length(s);
  outLen := 0;
  for i := 1 to len do
    Inc(outLen, Length(Entity(s[i])));
  SetLength(Result, outLen);
  j := 0;
  for i := 1 to len do
  begin
    e := Entity(s[i]);
    Move(e[1], Result[j + 1], Length(e));
    Inc(j, Length(e));
  end;
end;

function IsHeaderTChar(c: AnsiChar): Boolean;
begin
  case c of
    '0'..'9', 'A'..'Z', 'a'..'z',
    '!', '#', '$', '%', '&', '''', '*', '+', '-', '.', '^', '_', '`', '|', '~':
      Result := True;
  else
    Result := False;
  end;
end;

function IsHexChar(c: AnsiChar): Boolean;
begin
  case c of
    '0'..'9', 'A'..'F', 'a'..'f':
      Result := True;
  else
    Result := False;
  end;
end;

function HexNibble(c: AnsiChar): Integer;
begin
  if (c >= '0') and (c <= '9') then
    Result := Ord(c) - Ord('0')
  else if (c >= 'A') and (c <= 'F') then
    Result := Ord(c) - Ord('A') + 10
  else if (c >= 'a') and (c <= 'f') then
    Result := Ord(c) - Ord('a') + 10
  else
    Result := -1;
end;

function HasDangerousPercentEncoding(const s: AnsiString): Boolean;
var
  i, v1, v2, octet: Integer;
begin
  Result := False;
  if Length(s) < 3 then
    Exit;
  i := 1;
  while i <= Length(s) - 2 do
  begin
    if s[i] = '%' then
    begin
      if IsHexChar(s[i + 1]) and IsHexChar(s[i + 2]) then
      begin
        v1 := HexNibble(s[i + 1]);
        v2 := HexNibble(s[i + 2]);
        if (v1 >= 0) and (v2 >= 0) then
        begin
          octet := (v1 shl 4) or v2;
          if (octet = 0) or (octet = 10) or (octet = 13) then
          begin
            Result := True;
            Exit;
          end;
        end;
      end;
      Inc(i, 3);
      Continue;
    end;
    Inc(i);
  end;
end;

function ParseHeaderLineStrict(const Line: AnsiString;
  var HeaderNameUpper, HeaderValue: AnsiString): Boolean;
var
  i, p: Integer;
  c: AnsiChar;
begin
  Result := False;
  HeaderNameUpper := '';
  HeaderValue := '';

  if Line = '' then
    Exit;

  // RFC 9112: obs-fold lines are invalid for normal HTTP messages.
  if (Line[1] = ' ') or (Line[1] = #9) then
    Exit;

  // RFC 9110: reject dangerous and invalid controls in field lines.
  for i := 1 to Length(Line) do
  begin
    c := Line[i];
    if (c = #0) or (c = #10) or (c = #13) then
      Exit;
  end;

  p := Pos(':', Line);
  if p <= 1 then
    Exit;

  for i := 1 to p - 1 do
  begin
    if not IsHeaderTChar(Line[i]) then
      Exit;
  end;

  HeaderNameUpper := UpperCase(Copy(Line, 1, p - 1));
  HeaderValue := Copy(Line, p + 1, Length(Line) - p);

  // Trim OWS around field-value per RFC 9110 field parsing rules.
  while (Length(HeaderValue) > 0) and
        ((HeaderValue[1] = ' ') or (HeaderValue[1] = #9)) do
    Delete(HeaderValue, 1, 1);

  while (Length(HeaderValue) > 0) and
        ((HeaderValue[Length(HeaderValue)] = ' ') or
         (HeaderValue[Length(HeaderValue)] = #9)) do
    SetLength(HeaderValue, Length(HeaderValue) - 1);

  for i := 1 to Length(HeaderValue) do
  begin
    c := HeaderValue[i];
    if (c = #0) or (c = #10) or (c = #13) then
      Exit;
    if ((Ord(c) < 32) and (c <> #9)) or (Ord(c) = 127) then
      Exit;
  end;

  // Defense-in-depth: reject encoded CR/LF/NUL in header values.
  if HasDangerousPercentEncoding(HeaderValue) then
    Exit;

  Result := True;
end;

// CGI Query Parameter Security Functions
// Implements defense-in-depth for ISINDEX-style queries per RFC 3875 Section 4.4
// Reference: https://datatracker.ietf.org/doc/html/rfc3875#section-4.4
//
// Two layers of protection:
// 1. Whitelist validation (optional, enabled by STRICT_CGI_PARAMS define)
// 2. Apache-style shell metacharacter escaping (always active)

{$IFDEF STRICT_CGI_PARAMS}
// Whitelist validation: Only allow safe characters in CGI query parameters
// Returns True if the parameter contains only safe characters
// This is the first layer - rejects requests with unsafe characters
function IsQueryParamSafe(const s: AnsiString): Boolean;
var
  i: Integer;
  c: AnsiChar;
begin
  Result := True;
  if Length(s) = 0 then Exit;
  // RFC 3875 Section 4.4: Search words MUST NOT begin with a hyphen
  // This prevents parameters from being interpreted as command-line switches
  if (s[1] = '-') or (s[1] = '/') or (s[1] = '\') then
  begin
    Result := False;
    Exit;
  end;
  for i := 1 to Length(s) do
  begin
    c := s[i];
    // Allow: A-Z, a-z, 0-9, hyphen, underscore, dot, forward slash, backslash, colon
    if not ((c >= 'A') and (c <= 'Z')) and
       not ((c >= 'a') and (c <= 'z')) and
       not ((c >= '0') and (c <= '9')) and
       (c <> '-') and (c <> '_') and (c <> '.') and
       (c <> '/') and (c <> '\') and (c <> ':') then
    begin
      Result := False;
      Exit;
    end;
  end;
end;
{$ENDIF}

// Apache-style shell metacharacter escaping for Windows
// Escapes dangerous characters with caret (^) and wraps in quotes
// Based on Apache httpd ap_escape_shell_cmd() and PHP escapeshellcmd()
// This is the second layer - always active as defense-in-depth
// Reference: https://datatracker.ietf.org/doc/html/rfc3875#section-7.2
function EscapeShellParam(const s: AnsiString): AnsiString;
const
  // Windows shell metacharacters that need escaping
  DangerousChars = '&|<>^()%!`;$[]{}*?~';
var
  i: Integer;
  c: AnsiChar;
begin
  Result := '';
  for i := 1 to Length(s) do
  begin
    c := s[i];
    // Block newlines entirely - cannot be safely escaped on Windows
    if (c = #10) or (c = #13) then
      Continue;
    // Special handling for double quotes and MSVCRT CommandLineToArgvW
    // A double quote must be escaped with a backslash (\")
    if c = '"' then
      Result := Result + '\'
    // Escape dangerous characters with caret (Windows cmd.exe escape char)
    else if Pos(c, DangerousChars) > 0 then
      Result := Result + '^';

    // Also escape single quotes for consistency though cmd.exe doesn't use them
    if c = '''' then
       Result := Result + '^';

    Result := Result + c;
  end;
  // Wrap in quotes for additional safety
  if Result <> '' then
  begin
    // If the string ends with a backslash, double it so it doesn't escape the closing quote
    if Result[Length(Result)] = '\' then
      Result := Result + '\';
    Result := '"' + Result + '"';
  end;
end;

// TINYWEB_CGI_TIMEOUT holds the time limit of one CGI script in seconds.
// Anything that is not a whole number from 1 to CCgiTimeoutMaxSecs selects
// the default.
function ParseCgiTimeoutSecs(const S: AnsiString): DWORD;
var
  V: Integer;
begin
  V := 0;
  if (S = '') or not _Val(S, V) or (V < 1) or (V > CCgiTimeoutMaxSecs) then
    Result := CCgiTimeoutDefaultSecs
  else
    Result := V;
end;

// Milliseconds left of TotalMs counted from StartTick. The subtraction is
// done in DWORD, so a wrap of the tick counter does not disturb it.
function MsLeft(StartTick, NowTick, TotalMs: DWORD): DWORD;
var
  Elapsed: DWORD;
begin
  Elapsed := NowTick - StartTick;
  if Elapsed >= TotalMs then
    Result := 0
  else
    Result := TotalMs - Elapsed;
end;

function CancelSynchronousIo(hThread: THandle): BOOL; stdcall;
  external 'kernel32.dll' name 'CancelSynchronousIo';

// Waits for a pipe thread up to GraceMs. A thread still blocked after that
// sits in ReadFile or WriteFile on a pipe whose other end is held open by
// a process the script started, so its I/O is cancelled until it returns.
// The thread is told to stop first: such a process may keep the pipe
// flowing, and a cancelled read would otherwise be followed by another.
procedure JoinPipeThread(T: TThread; GraceMs: DWORD);
begin
  if WaitForSingleObject(T.Handle, GraceMs) <> WAIT_TIMEOUT then
    Exit;
  T.Terminate;
  repeat
    CancelSynchronousIo(T.Handle);
  until WaitForSingleObject(T.Handle, 50) <> WAIT_TIMEOUT;
end;

function ExecuteScript(const AExecutable, APath, AScript, AQueryParam, AEnvStr,
  AStdInStr: AnsiString; Buffer: THTTPServerThreadBuffer; SelfThr: TThread;
  var ErrorMsg, StdErrStr: AnsiString): TEntityHeader;
var
  SI: TStartupInfoA;
  PI: TProcessInformation;
  Security: TSecurityAttributes;
  Waits: array[0..1] of THandle;
  w, StartTick, JoinTick, Grace: DWORD;
  Killed, TimedOut: Boolean;
  si_r, si_w, so_r, so_w, se_r, se_w: THandle;
  b: Boolean;
  Collector: TCollector;
  EntityHeader: TEntityHeader;
  PipeReadStdThread: TPipeReadStdThread;
  PipeWriteStdThread: TPipeWriteStdThread;
  PipeReadErrThread: TPipeReadErrThread;
  s: AnsiString;

  function ReportGUI: AnsiString;
  var
    d, n, e: AnsiString;
  begin
    d := '';
    n := '';
    e := '';
    FSPlit(AExecutable, d, n, e);
    Result := n + e + ' is a GUI application';
  end;

begin
  Result := nil;

  FillChar(Security, SizeOf(Security), 0);
  with Security do
  begin
    nLength := SizeOf(TSecurityAttributes);
    lpSecurityDescriptor := nil;
    bInheritHandle := True;
  end;

  si_r := 0;
  si_w := 0;
  so_r := 0;
  so_w := 0;
  se_r := 0;
  se_w := 0;

  FillChar(PI, SizeOf(PI), 0);

  FillChar(SI, SizeOf(SI), 0);
  SI.CB := SizeOf(SI);
  SI.dwFlags := STARTF_USESTDHANDLES or STARTF_USESHOWWINDOW;
  SI.wShowWindow := SW_HIDE;
  if AExecutable = AScript then
    s := AExecutable
  else
    s := AExecutable + ' ' + AScript;
  // Apply Apache-style escaping to query parameter (always active)
  if AQueryParam <> '' then
    s := s + ' ' + EscapeShellParam(AQueryParam);
  s := DelSpaces(s);

  // A child inherits every inheritable handle that exists at the moment it
  // is created. The lock keeps the script ends of these pipes away from a
  // script started by another thread, which would hold them open after
  // this script has exited. The server ends are never inherited.
  EnterCriticalSection(CgiSpawnCS);
  b := (s <> '') and (AEnvStr <> '') and (APath <> '') and
    CreatePipe(si_r, si_w, @Security, 0) and
    CreatePipe(so_r, so_w, @Security, 0) and
    CreatePipe(se_r, se_w, @Security, 0);
  if b then
  begin
    SetHandleInformation(si_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(so_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(se_r, HANDLE_FLAG_INHERIT, 0);
    SI.hStdInput := si_r;
    SI.hStdOutput := so_w;
    SI.hStdError := se_w;
    b := CreateProcessA(nil, // pointer to name of executable module
      @(s[1]), // pointer to command line AnsiString
      nil, // pointer to process security attributes
      nil, // pointer to thread security attributes
      True, // handle inheritance flag
      CREATE_SUSPENDED, // creation flags
      @(AEnvStr[1]), // pointer to new environment block
      @(APath[1]), // pointer to current directory name
      SI, // pointer to STARTUPINFO
      PI // pointer to PROCESS_INFORMATION
      );
  end;
  if not b then
    ErrorMsg := SysErrorMsg(GetLastError);
  // The script has its own copies of these three ends.
  CloseHandles([si_r, so_w, se_w]);
  LeaveCriticalSection(CgiSpawnCS);

  if b then
  begin
    { --$IFDEF CHECK_GUI }
    if WaitForInputIdle(PI.hProcess, 0) = WAIT_TIMEOUT then
    begin
      ErrorMsg := ReportGUI;
      TerminateProcess(PI.hProcess, 0);
      CloseHandle(PI.hThread);
      CloseHandle(PI.hProcess);
      b := False;
    end;
    { --$ENDIF }
  end;

  if not b then
  begin
    CloseHandles([si_w, so_r, se_r]);
    Exit;
  end;

  if AStdInStr = '' then
  begin
    PipeWriteStdThread := nil;
    CloseHandle(si_w);
  end
  else
  begin
    PipeWriteStdThread := TPipeWriteStdThread.Create(True);
    PipeWriteStdThread.s := AStdInStr;
    PipeWriteStdThread.HPipe := si_w;
    PipeWriteStdThread.Suspended := False;
  end;

  PipeReadErrThread := TPipeReadErrThread.Create(True);
  PipeReadErrThread.HPipe := se_r;
  PipeReadErrThread.Suspended := False;

  Collector := TCollector.Create;
  EntityHeader := TEntityHeader.Create;
  PipeReadStdThread := TPipeReadStdThread.Create(True);
  PipeReadStdThread.Priority := tpLower;
  PipeReadStdThread.Collector := Collector;
  PipeReadStdThread.EntityHeader := EntityHeader;
  PipeReadStdThread.Buffer := @Buffer;
  PipeReadStdThread.HPipe := so_r;
  PipeReadStdThread.Suspended := False;

  SelfThr.Priority := tpLowest;

  StartTick := GetTickCount;
  ResumeThread(PI.hThread);
  CloseHandle(PI.hThread);

  // The wait ends when the script exits, when its output is rejected, or
  // when the time limit passes. A reader that met the end of the stream
  // leaves the script the rest of its time. In every case but a plain
  // exit the script is terminated.
  Waits[0] := PI.hProcess;
  Waits[1] := PipeReadStdThread.Handle;
  w := WaitForMultipleObjects(2, @Waits, False, CgiTimeoutMs);
  if (w = WAIT_OBJECT_0 + 1) and not PipeReadStdThread.Error then
    w := WaitForSingleObject(PI.hProcess,
      MsLeft(StartTick, GetTickCount, CgiTimeoutMs));
  Killed := w <> WAIT_OBJECT_0;
  TimedOut := w = WAIT_TIMEOUT;
  if Killed then
  begin
    TerminateProcess(PI.hProcess, 1);
    WaitForSingleObject(PI.hProcess, CCgiPipeGraceMs);
  end;
  CloseHandle(PI.hProcess);

  // A process the script started can hold the pipes open after the script
  // is gone. The pipe threads get what is left of the time limit, and not
  // less than CCgiPipeGraceMs, to meet the end of their streams; after a
  // terminated script they get none.
  Grace := 0;
  if not Killed then
  begin
    Grace := MsLeft(StartTick, GetTickCount, CgiTimeoutMs);
    if Grace < CCgiPipeGraceMs then
      Grace := CCgiPipeGraceMs;
  end;
  JoinTick := GetTickCount;

  // StdIn: the writer thread closes its end itself
  if PipeWriteStdThread <> nil then
  begin
    JoinPipeThread(PipeWriteStdThread, MsLeft(JoinTick, GetTickCount, Grace));
    PipeWriteStdThread.Terminate;
    FreeObject(PipeWriteStdThread);
  end;

  // Close StdErr
  JoinPipeThread(PipeReadErrThread, MsLeft(JoinTick, GetTickCount, Grace));
  PipeReadErrThread.Terminate;
  StdErrStr := PipeReadErrThread.s;
  FreeObject(PipeReadErrThread);
  CloseHandle(se_r);

  // Close StdOut
  JoinPipeThread(PipeReadStdThread, MsLeft(JoinTick, GetTickCount, Grace));
  PipeReadStdThread.Terminate;
  SelfThr.Priority := tpNormal;
  CloseHandle(so_r);

  if TimedOut then
    ErrorMsg := 'CGI script timed out'
  else if PipeReadStdThread.Error then
    ErrorMsg := 'CGI output rejected';
  if Killed or PipeReadStdThread.Error or not Collector.GotEntityBody then
    FreeObject(Collector);
  FreeObject(PipeReadStdThread);
  if Collector = nil then
    FreeObject(EntityHeader)
  else
  begin
    if Collector.ContentLength = 0 then
    begin
      Collector.ContentLength := Length(Collector.EntityBody);
      EntityHeader.ContentLength := ItoS(Collector.ContentLength);
    end;
    EntityHeader.CopyEntityBody(Collector);
    FreeObject(Collector);
    Result := EntityHeader;
  end;
end;

{$IFDEF LOGGING}

procedure AddAgentLog(const AAgent: AnsiString);
var
  s: AnsiString;
  b: DWORD;
  slen: Integer;
begin
  s := AAgent + #13#10;
  slen := Length(s);
  b := 0;
  EnterCriticalSection(CSAgentLog);
  WriteFile(HAgentLog, s[1], slen, b, nil);
  LeaveCriticalSection(CSAgentLog);
  AgentLogFlusher.Signal;
end;

procedure AddRefererLog(const ARefererSrc, ARefererDst: AnsiString);
var
  s: AnsiString;
  b: DWORD;
  slen: Integer;
begin
  if ARefererSrc = '' then
    Exit;
  s := ARefererSrc + ' -> ' + ARefererDst + #13#10;
  slen := Length(s);
  b := 0;
  EnterCriticalSection(CSRefererLog);
  WriteFile(HRefererLog, s[1], slen, b, nil);
  LeaveCriticalSection(CSRefererLog);
  RefererLogFlusher.Signal;
end;

function CurTime: AnsiString;
var
  lt: TSystemTime;
  b: Integer;
  s: AnsiString;
begin
  s := '';
  FillChar(lt, SizeOf(lt), 0);
  GetLocalTime(lt);
  b := TimeZoneBias;
  if b < 0 then
  begin
    b := -b;
    s := s + '+'
  end
  else
    s := s + '-';
  b := b div 60;
  Result := '[' + ItoSz(lt.wDay, 2) + '/' + MonthE(lt.wMonth) + '/' +
    ItoS(lt.wYear) + ':' + ItoSz(lt.wHour, 2) + ':' + ItoSz(lt.wMinute, 2) + ':'
    + ItoSz(lt.wSecond, 2) + ' ' + s + ItoSz(b div 60, 2) +
    ItoSz(b mod 60, 2) + ']';
end;

procedure AddAccessLog(const ARemoteHost, ARequestLine, AHTTPVersion,
  AUserName: AnsiString; AStatusCode, ALength: Integer);
var
  AuthUser, z, k: AnsiString;
  b: DWORD;
  slen: Integer;
begin
  if ALength = -1 then
    z := '-'
  else
    z := ItoS(ALength);
  if AHTTPVersion = '' then
    k := ''
  else
    k := ' ' + AHTTPVersion;
  if AUserName = '' then
    AuthUser := '-'
  else
    AuthUser := AUserName;
  z := ARemoteHost +
  // Remote hostname (or IP number if DNS hostname is not available)
    ' - ' + // rfc-931
    AuthUser + ' ' + // The username as which the user has authenticated himself
    CurTime + ' ' + // Date and time of the request
    '"' + ARequestLine + k + '" ' +
  // The request line, log-escaped by the caller via EscapeForLog so that
  // control bytes, '#', '"', and '\' are rendered as '#XX' hex. Callers
  // must pre-escape every component they pass here.
    ItoS(AStatusCode) + ' ' + // The HTTP status code returned to the client
    z + // The content-length of the document transferred
    #13#10;
  slen := Length(z);
  b := 0;
  EnterCriticalSection(CSAccessLog);
  WriteFile(HAccessLog, z[1], slen, b, nil);
  LeaveCriticalSection(CSAccessLog);
  AccessLogFlusher.Signal;
end;

procedure AddErrorLog(const AErr: AnsiString);
var
  s: AnsiString;
  b: DWORD;
  slen: Integer;
begin
  s := CurTime + ' ' + AErr + #13#10;
  slen := Length(s);
  b := 0;
  EnterCriticalSection(CSErrorLog);
  WriteFile(HErrorLog, s[1], slen, b, nil);
  LeaveCriticalSection(CSErrorLog);
  ErrorLogFlusher.Signal;
end;
{$ENDIF}

constructor THttpResponseDataEntity.Create(AEntityHeader: TEntityHeader);
begin
  inherited Create;
  FEntityHeader := AEntityHeader;
end;

constructor THttpResponseErrorCode.Create(AErrorCode: Integer);
begin
  inherited Create;
  FErrorCode := AErrorCode;
end;

constructor THttpResponseDataFileHandle.Create(AHandle: THandle);
begin
  FHandle := AHandle
end;

function LocalFNameSafe(const AFName: AnsiString): Boolean; forward;

var
  // Startup final paths of the root and cgi-bin, no trailing backslash;
  // ScriptsFinalPath is '' when cgi-bin does not exist.
  RootFinalPath, ScriptsFinalPath: AnsiString;

// True when Handle is a regular disk file whose final path lies inside the
// web root and outside cgi-bin, checked below the root and as its own path.
function HandleServable(Handle: THandle): Boolean;
var
  fa: DWORD;
  FinalPath: AnsiString;
begin
  Result := False;
  if GetFileType(Handle) <> FILE_TYPE_DISK then
    Exit;
  fa := GetFileAttrByHandle(Handle);
  if (fa = INVALID_FILE_ATTRIBUTES) or ((fa and (FILE_ATTRIBUTE_DIRECTORY or
    FILE_ATTRIBUTE_HIDDEN or FILE_ATTRIBUTE_SYSTEM)) <> 0) then
    Exit;
  FinalPath := GetFinalPathByHandle(Handle);
  if (FinalPath = '') or (not PathWithinDir(FinalPath, RootFinalPath)) or
    PathWithinDir(FinalPath, RootFinalPath + '\' + ScriptsPath) or
    PathWithinDir(FinalPath, ScriptsFinalPath) then
    Exit;
  Result := True;
end;

// Sends a static file for the URI and CGI Location routes; refused unless the
// spelling, lexical containment and HandleServable on the opened handle pass.
function OpenRequestedFile(const AFName: AnsiString; thr: THTTPServerThread;
  d: THTTPData): TAbstractHttpResponseData;
var
  i: Integer;
  FHandle: THandle;
  z: AnsiString;
  fa: DWORD;
begin
  if AFName = '' then
  begin
    Result := nil;
    Exit;
  end;
  if (not LocalPathSpellingOK(AFName)) or
    (not PathWithinDir(AFName, ParamStr1)) or
    PathWithinDir(AFName, ParamStr1 + '\' + ScriptsPath) or
    (not LocalFNameSafe(AFName)) then
  begin
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;
  fa := GetFileAttributesA(@(AFName[1]));
  if ((fa and FILE_ATTRIBUTE_DIRECTORY) <> 0) or
    ((fa and FILE_ATTRIBUTE_HIDDEN) <> 0) or
    ((fa and FILE_ATTRIBUTE_SYSTEM) <> 0) then
  begin
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;
  FHandle := _CreateFile(AFName, [cRead, cSequentialScan]);
  if FHandle = INVALID_HANDLE_VALUE then
  begin
{$IFDEF LOGGING}
    AddErrorLog('access to ' + AFName + ' failed for ' + thr.RemoteHost +
      ', reason: ' + SysErrorMsg(GetLastError));
{$ENDIF}
    Result := THttpResponseErrorCode.Create(404);
    Exit;
  end;
  if not HandleServable(FHandle) then
  begin
{$IFDEF LOGGING}
    AddErrorLog('access to ' + EscapeForLog(AFName) + ' refused for ' +
      thr.RemoteHost + ', reason: the opened object is not a regular file ' +
      'inside the web root and outside ' + ScriptsPath);
{$ENDIF}
    ClearHandle(FHandle);
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;
  if not GetFileNfoByHandle(FHandle, d.FileNfo) then
  begin
    ClearHandle(FHandle);
    Result := THttpResponseErrorCode.Create(404);
    Exit;
  end;
  z := LowerCase(CopyLeft(ExtractFileExt(AFName), 2));
  if z <> '' then
  begin
    i := -1;
    if not ContentTypes.Search(@z, i) then
      z := ''
    else
      z := TContentType(ContentTypes.FList^[i]).ContentType;
  end;
  if z = '' then
    z := 'text/plain';
  d.ResponseEntityHeader := TEntityHeader.Create;
  d.ResponseEntityHeader.ContentType := z;
  d.ResponseEntityHeader.EntityLength := d.FileNfo.Size;
  d.ResponseEntityHeader.LastModified := FileTimeToStr(d.FileNfo.Time);
  d.ResponseGeneralHeader.Date := FileTimeToStr(uGetSystemTime);
  Result := THttpResponseDataFileHandle.Create(FHandle);
end;

function GetEnvStr(thr: THTTPServerThread; d: THTTPData;
  const PathInfo: AnsiString): AnsiString;
var
  s: AnsiString;
  AuxS: AnsiString;
  p: PAnsiChar;
  j: Integer;

  procedure Add(const Name, Value: AnsiString);
  begin
    s := s + Name + '=' + Value + #0
  end;

begin
  s := '';
  p := GetEnvironmentStringsA;
  j := 0;
  while (p[j] <> #0) or (p[j + 1] <> #0) do
    Inc(j);
  Inc(j);
  SetLength(s, j);
  Move(p^, s[1], j);
  FreeEnvironmentStringsA(p);
  AuxS := PathInfo;
  Replace('\', '/', AuxS);
  if AuxS <> '' then
    AuxS := '/' + AuxS;
  Add('PATH_INFO', AuxS);
  if AuxS <> '' then
    AuxS := ParamStr1 + '\' + PathInfo;
  Add('PATH_TRANSLATED', AuxS);
  Add('REMOTE_HOST', thr.RemoteHost);
  Add('REMOTE_ADDR', thr.RemoteAddr);
  Add('GATEWAY_INTERFACE', 'CGI/1.1');
  Add('SCRIPT_NAME', d.URIPath);
  Add('REQUEST_METHOD', d.Method);
  Add('HTTP_ACCEPT', d.RequestRequestHeader.Accept); // Section 14.1
  Add('HTTP_ACCEPT_CHARSET', d.RequestRequestHeader.AcceptCharset);
  // Section 14.2
  Add('HTTP_ACCEPT_ENCODING', d.RequestRequestHeader.AcceptEncoding);
  // Section 14.3
  Add('HTTP_ACCEPT_LANGUAGE', d.RequestRequestHeader.AcceptLanguage);
  // Section 14.4
  Add('HTTP_FROM', d.RequestRequestHeader.From); // Section 14.22
  Add('HTTP_HOST', d.RequestRequestHeader.Host); // Section 14.23
  Add('HTTP_REFERER', d.RequestRequestHeader.Referer); // Section 14.37
  Add('HTTP_USER_AGENT', d.RequestRequestHeader.UserAgent); // Section 14.42
  Add('HTTP_COOKIE', d.RequestRequestHeader.Cookie);
  Add('QUERY_STRING', d.URIQuery);
  Add('SERVER_SOFTWARE', CServerName);
  Add('SERVER_NAME', 'RITLABS S.R.L.');
  Add('SERVER_PROTOCOL', d.HTTPVersion);
  Add('SERVER_PORT', ItoS(thr.Socket.FPort));
  Add('CONTENT_TYPE', d.RequestEntityHeader.ContentType);
  Add('CONTENT_LENGTH', d.RequestEntityHeader.ContentLength);
  Add('USER_NAME', d.AuthUser);
  Add('USER_PASSWORD', d.AuthPassword);
  Add('AUTH_TYPE', d.AuthType);
  Result := s + #0;
end;

// ReturnNewLocation - Creates HTTP 302 redirect response
// CVE-2024-5193 FIX: ALocation is sanitized via StripCRLF() before use
function ReturnNewLocation(const ALocation: AnsiString; d: THTTPData)
  : TAbstractHttpResponseData;
begin
  // CVE-2024-5193: Strip CRLF to prevent HTTP header injection
  // Without this, attacker could inject headers via: GET /path%0D%0AEvil:Header
  d.ResponseResponseHeader.Location := StripCRLF(ALocation);
  Result := THttpResponseErrorCode.Create(302);
end;

// lkURL for scheme://..., lkFilePath for X:\..., else lkRefused; values with
// control bytes or of CMaxLocationLength bytes or more are refused.
function ClassifyLocation(const s: AnsiString): TLocationKind;
const
  CMaxLocationLength = 8192;
var
  i: Integer;
begin
  Result := lkRefused;
  if (s = '') or (Length(s) >= CMaxLocationLength) then
    Exit;
  for i := 1 to Length(s) do
    if (s[i] < ' ') or (s[i] = #127) then
      Exit;
  if (Length(s) >= 3) and (s[1] in ['A' .. 'Z', 'a' .. 'z']) and
    (s[2] = ':') and (s[3] = '\') then
  begin
    Result := lkFilePath;
    Exit;
  end;
  if not (s[1] in ['A' .. 'Z', 'a' .. 'z']) then
    Exit;
  i := 2;
  while (i <= Length(s)) and (s[i] in ['A' .. 'Z', 'a' .. 'z', '0' .. '9',
    '+', '-', '.']) do
    Inc(i);
  if Copy(s, i, 3) = '://' then
    Result := lkURL;
end;

type
  TExecutableCache = class
    LocalFName, sResult: AnsiString;
    ReturnValue: HInst;
  end;

  TExecutableCacheColl = class(TSortedColl)
    function Compare(Key1, Key2: Pointer): Int64; override;
    function KeyOf(Item: Pointer): Pointer; override;
  end;

var
  ExecutableCache: TExecutableCacheColl;

function TExecutableCacheColl.Compare(Key1, Key2: Pointer): Int64;
begin
  Compare := CompareStr(PAnsiString(Key1)^, PAnsiString(Key2)^);
end;

function TExecutableCacheColl.KeyOf(Item: Pointer): Pointer;
begin
  Result := @TExecutableCache(Item).LocalFName;
end;

function FindExecutableCached(const LocalFName, sPath: AnsiString;
  var s: AnsiString): HInst;
var
  i: Integer;
  c: TExecutableCache;
  p: Pointer;
begin
  if (LocalFName = '') or (sPath = '') then
  begin
    Result := 0;
    Exit;
  end;
  ExecutableCache.Enter;
  i := -1;
  if ExecutableCache.Search(@LocalFName, i) then
  begin
    p := ExecutableCache[i];
    c := TExecutableCache(p);
    s := StrAsg(c.sResult);
    Result := c.ReturnValue;
  end
  else
  begin
    SetLength(s, CMaxExecutablePathLength);
    Result := FindExecutable(@(LocalFName[1]), @(sPath[1]), @s[1]);
    c := TExecutableCache.Create;
    c.ReturnValue := Result;
    c.LocalFName := StrAsg(LocalFName);
    if Result > 32 then
    begin
      SetLength(s, NulSearch(s[1]));
      c.sResult := StrAsg(s);
    end;
    ExecutableCache.AtInsert(i, c);
  end;
  ExecutableCache.Leave;
end;

type
  TRootCache = class
    FURI, FResult: AnsiString;
    IsCGI: Boolean;
  end;

  TRootCacheColl = class(TSortedColl)
    function Compare(Key1, Key2: Pointer): Int64; override;
    function KeyOf(Item: Pointer): Pointer; override;
  end;

var
  RootCacheColl: TRootCacheColl;

function TRootCacheColl.Compare(Key1, Key2: Pointer): Int64;
begin
  Compare := CompareStr(PAnsiString(Key1)^, PAnsiString(Key2)^);
end;

function TRootCacheColl.KeyOf(Item: Pointer): Pointer;
begin
  Result := @TRootCache(Item).FURI;
end;

function FindRootFileEx(const AURI: AnsiString; var IsCGI: Boolean): AnsiString;
var
  s, z: AnsiString;
begin
  IsCGI := False;
  Result := ParamStr1 + AURI + 'index.html';
  if FileExists(Result) then
    Exit;
  Result := ParamStr1 + AURI + 'index.htm';
  if FileExists(Result) then
    Exit;
  Result := ParamStr1 + AURI + 'index.html';
  s := GetEnvVariable('PATHEXT');
  while s <> '' do
  begin
    z := '';
    GetWrd(s, z, ';');
    if Length(z) < 2 then
      Continue;
    if z[1] <> '.' then
      Continue;
    z := ParamStr1 + '\' + ScriptsPath + AURI + 'index' + z;
    if FileExists(z) then
    begin
      Result := z;
      IsCGI := True;
      Exit
    end;
  end;
end;

function FindRootFile(const AURI: AnsiString; var IsCGI: Boolean): AnsiString;
var
  Found: Boolean;
  i: Integer;
  c: TRootCache;
  p: Pointer;
begin
  RootCacheColl.Enter;
  i := -1;
  Found := RootCacheColl.Search(@AURI, i);
  if Found then
  begin
    p := RootCacheColl[i];
    c := TRootCache(p);
    IsCGI := c.IsCGI;
    Result := StrAsg(c.FResult);
  end else
  begin
    Result := '';
  end;
  RootCacheColl.Leave;
  if Found then
  begin
    Exit;
  end;
  Result := FindRootFileEx(AURI, IsCGI);
  RootCacheColl.Enter;
  if not RootCacheColl.Search(@AURI, i) then
  begin
    c := TRootCache.Create;
    c.FURI := StrAsg(AURI);
    c.FResult := StrAsg(Result);
    c.IsCGI := IsCGI;
    RootCacheColl.AtInsert(i, c);
  end;
  RootCacheColl.Leave;

end;

// IsReservedDeviceName answers whether one path component names a Windows
// reserved device; FileIsRegular validates that a filename is a regular file,
// not such a device. Windows reserved names can be accessed regardless of
// extension (e.g., "CON.txt" still refers to the console device).
//
// References:
//   - Microsoft Docs "Naming Files, Paths, and Namespaces":
//     https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file
//   - MSDN "CreateFile function" remarks on reserved names:
//     https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea
//   - CWE-22: Improper Limitation of a Pathname to a Restricted Directory
//     https://cwe.mitre.org/data/definitions/22.html
//
// Device names blocked:
//   CON      - Console (keyboard input, screen output)
//   PRN      - Default printer (legacy, maps to LPT1)
//   AUX      - Auxiliary device (legacy, maps to COM1)
//   NUL      - Null device (discards all writes)
//   COM0-9   - Serial communication ports (COM0 supported on some systems)
//   LPT0-9   - Parallel printer ports (LPT0 supported on some systems)
//   CONIN$   - Console input stream
//   CONOUT$  - Console output stream
//   CLOCK$   - Real-time clock device (legacy DOS device)
//
function IsReservedDeviceName(const AName: AnsiString): Boolean;
const
  CDot: AnsiChar = '.';
  // Device names delimited by #1 for efficient substring search.
  // Both numbered (COM1-9, LPT1-9) and unnumbered (COM, LPT) forms blocked.
  // COM0 and LPT0 added for completeness (supported on some Windows versions).
  fDevices: AnsiString =
    #1'CON'#1'PRN'#1'AUX'#1'NUL'#1'CLOCK$'#1'CONIN$'#1'CONOUT$'
    + #1'COM0'#1'COM1'#1'COM2'#1'COM3'#1'COM4'#1'COM5'#1'COM6'#1'COM7'#1'COM8'#1'COM9'
    + #1'LPT'#1'LPT0'#1'LPT1'#1'LPT2'#1'LPT3'#1'LPT4'#1'LPT5'#1'LPT6'#1'LPT7'#1'LPT8'#1'LPT9'#1;
var
  i: Integer;
  s: AnsiString;
begin
  // The part before the first dot names the device, and Windows ignores
  // spaces at its end, so 'CON .txt' is the console as well.
  s := UpperCase(AName);
  i := Pos(CDot, s);
  if i > 0 then
    Delete(s, i, Length(s) - i + 1);
  while (s <> '') and (s[Length(s)] = ' ') do
    Delete(s, Length(s), 1);
  Result := (s <> '') and (Pos(#1 + s + #1, fDevices) > 0);
end;

// Accepts only X:\ plus single-backslash components; refuses '/', extra ':',
// a trailing dot or space, wildcards, control bytes and device names.
function LocalPathSpellingOK(const s: AnsiString; CodePage: Cardinal = 0): Boolean;
var
  i, n, Start: Integer;
  Component: AnsiString;
begin
  Result := False;
  if (Length(s) < 4) or (Length(s) >= MAX_PATH) then
    Exit;
  if not (s[1] in ['A' .. 'Z', 'a' .. 'z']) or (s[2] <> ':') or
    (s[3] <> '\') then
    Exit;
  Start := 4;
  i := 4;
  while i <= Length(s) + 1 do
  begin
    if (i <= Length(s)) and (s[i] <> '\') then
    begin
      n := AnsiCharLength(s, i, CodePage);
      if (n = 1) and ((s[i] < ' ') or (s[i] = #127) or
        (s[i] in ['/', ':', '*', '?', '"', '<', '>', '|'])) then
        Exit;
      // A lead byte must not carry NUL or a control byte along as its
      // trail byte.
      if (n = 2) and ((s[i + 1] < ' ') or (s[i + 1] = #127)) then
        Exit;
      Inc(i, n);
      Continue;
    end;
    Component := Copy(s, Start, i - Start);
    // A trailing dot also covers the '.' and '..' components.
    if (Component = '') or (Component[Length(Component)] in ['.', ' ']) or
      IsReservedDeviceName(Component) then
      Exit;
    Start := i + 1;
    Inc(i);
  end;
  Result := True;
end;

function FileIsRegular(const FN: AnsiString): Boolean;
var
  F: THandle;
  FT: DWORD;
  FileNameExpanded, s: AnsiString;
begin
  s := ExtractFileName(FN);
  if s = '' then
  begin
    Result := False;
    Exit;
  end;
  Result := not IsReservedDeviceName(s);
  if Result then
  begin
    FileNameExpanded := ExpandFileName(FN);
    if FileNameExpanded = '' then
    begin
      F := INVALID_HANDLE_VALUE
    end
    else
    begin
      F := Windows.CreateFileA(@(FileNameExpanded[1]), 0, FILE_SHARE_WRITE or
        FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    end;
    if F <> INVALID_HANDLE_VALUE then
    begin
      FT := GetFileType(F);
      Result := (FT = FILE_TYPE_DISK) or (FT = FILE_TYPE_UNKNOWN);
      CloseHandle(F);
    end;
  end;
end;

function LocalFNameSafe(const AFName: AnsiString): Boolean;
var
  ParentDir, Dir, FName: AnsiString;
  fa: DWORD;
begin
  Result := False;

  ParentDir := AFName;
  repeat
    Dir := ExtractFileDir(ParentDir);
    if (Dir = ParentDir) or (not(Length(Dir) < Length(ParentDir))) then
    begin
      Break;
    end;

    if (Length(Dir) <= 4) and StrEnds(Dir, ':\') then
    begin
      Result := True;
      Break;
    end;

    FName := ExtractFileName(ParentDir);
    // The full path, not the bare name: FileIsRegular opens what it checks,
    // and a bare name would resolve against the working directory.
    if (FName <> '') and (not FileIsRegular(ParentDir)) then
    begin
      Break;
    end;
    if Dir = '' then
    begin
      fa := INVALID_VALUE;
    end
    else
    begin
      fa := GetFileAttributesA(@(Dir[1]));
    end;
    if fa = INVALID_VALUE then
    begin
      Break;
    end;
    if ((fa and FILE_ATTRIBUTE_DIRECTORY) = 0) or
      ((fa and FILE_ATTRIBUTE_HIDDEN) <> 0) or
      ((fa and FILE_ATTRIBUTE_SYSTEM) <> 0) then
    begin
      Break;
    end;
    ParentDir := Dir;

  until False;
end;

function WebServerHttpResponse(thr: THTTPServerThread; d: THTTPData)
  : TAbstractHttpResponseData;
var
  sPath, sName, sExt, s: AnsiString;
  LocalFName: AnsiString;
  ii: HInst;
  ResponseEntityHeader: TEntityHeader;

var
  CgiFile: AnsiString;
  PathInfo: AnsiString;

  // Thanks to Nick McDaniel, Intranaut Inc. (21 January 1999)
  // We were having problems with files that had spaces in the name (C:\Program Files\).  The error that was being generated was "Internal Server Error: Can't open
  // To alleviate this problem, we added double quotes to executable and script name

  function QuoteSpaced(const s: AnsiString): AnsiString;
  var
    CSpace: AnsiChar;
  begin
    // Thanks to Vladimir A. Bakhvaloff (30 January 2000)
    // parameters to Pos() function were improperly ordered
    CSpace := ' ';
    if Pos(CSpace, DelSpaces(s)) <= 0 then
    // Does the file name contain space characters inside?
    begin
      Result := s // No, return it as is
    end
    else
    begin
      Result := '"' + s + '"'; // Yes, add quotes
    end;
  end;

  procedure Exec;
  var
    StdErrStr: AnsiString;
  begin
    StdErrStr := '';
    ResponseEntityHeader := ExecuteScript(QuoteSpaced(s), sPath,
      QuoteSpaced(CgiFile), d.URIQueryParam, GetEnvStr(thr, d, PathInfo),
      d.RequestEntityHeader.EntityBody, thr.Buffer, thr, d.ErrorMsg,
      StdErrStr);
{$IFDEF LOGGING}
    if StdErrStr <> '' then
      AddErrorLog('CGI script ' + EscapeForLog(CgiFile) + ' for ' +
        EscapeForLog(thr.RemoteHost) + ' wrote to standard error: ' +
        EscapeForLog(StdErrStr));
{$ENDIF}
  end;

  function CgiFileOK: Boolean;
  var
    fa: DWORD;
    z, ts, comb: AnsiString;
  begin
    Result := False;
    comb := ParamStr1 + '\' + ScriptsPath;
    fa := GetFileAttributesA(@(comb[1]));
    if fa = INVALID_HANDLE_VALUE then
      Exit;
    if ((fa and FILE_ATTRIBUTE_DIRECTORY) = 0) or
      ((fa and FILE_ATTRIBUTE_HIDDEN) <> 0) or
      ((fa and FILE_ATTRIBUTE_SYSTEM) <> 0) then
      Exit;
    CgiFile := Copy(LocalFName, 1, Length(ParamStr1) + 1 + Length(ScriptsPath));
    PathInfo := CopyLeft(LocalFName, Length(CgiFile) + 2);
    ts := PathInfo;
    repeat
      z := '';
      GetWrd(ts, z, '\');
      CgiFile := CgiFile + '\' + z;
      fa := GetFileAttributesA(@(CgiFile[1]));
      if fa = INVALID_HANDLE_VALUE then
        Exit;
      if ((fa and FILE_ATTRIBUTE_DIRECTORY) = 0) and
        ((fa and FILE_ATTRIBUTE_HIDDEN) = 0) and
        ((fa and FILE_ATTRIBUTE_SYSTEM) = 0) then
      begin
        Result := True;
        Exit;
      end;
    until False;
  end;

  procedure RunCGI;
  begin
    FSPlit(CgiFile, sPath, sName, sExt);
    if UpperCase(sExt) = '.EXE' then
    begin
      s := CgiFile;
      Exec;
    end
    else
    begin
      ii := FindExecutableCached(CgiFile, sPath, s);
      if ii > 32 then
      begin
        if not FileExists(s) then
        begin
          d.ErrorMsg := SysErrorMsg(GetLastError);
{$IFDEF LOGGING}
          AddErrorLog('CGI script ' + EscapeForLog(CgiFile) + ' for ' +
            EscapeForLog(thr.RemoteHost) + ' has no interpreter at ' +
            EscapeForLog(s) + ', reason: ' + EscapeForLog(d.ErrorMsg));
{$ENDIF}
        end
        else
        begin
          Exec;
        end;
      end
      else
      begin
        if ii = 31 then
        begin
          s := CgiFile;
          Exec;
        end
        else
        begin
          d.ErrorMsg := SysErrorMsg(ii);
        end;
      end;
    end;
  end;

  procedure MakeHeaders;
  begin
    if ResponseEntityHeader = nil then
    begin
      if d.ErrorMsg = '' then
      begin
        d.ErrorMsg := 'CGI script ' + d.URIPath + ' returned nothing';
      end
      else
      begin
        d.ErrorMsg := 'Internal Server Error: ' + d.ErrorMsg;
      end;
      Result := THttpResponseErrorCode.Create(500);
    end
    else
    begin
      if ResponseEntityHeader.CGILocation <> '' then
      begin
        case ClassifyLocation(ResponseEntityHeader.CGILocation) of
          lkURL:
            Result := ReturnNewLocation(ResponseEntityHeader.CGILocation, d);
          lkFilePath:
            Result := OpenRequestedFile(ResponseEntityHeader.CGILocation,
              thr, d);
        else
          Result := THttpResponseErrorCode.Create(403);
        end;
      end
      else
      begin
        Result := THttpResponseDataEntity.Create(ResponseEntityHeader);
      end;
    end;
  end;

var
  CForwardSlash, CBackSlash, CZero, CSemicolon: AnsiChar;
  IsCGI: Boolean;
  CheckedURI, CDoubleDot, CDoubleBackslash, CDotEncosed: AnsiString;
begin
  Result := nil; // to avoid the uninitialized warning

  CBackSlash := '\';
  CForwardSlash := '/';
  ResponseEntityHeader := nil;
  s := d.URIPath;

  if Pos(CBackSlash, s) > 0 then
  begin
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;

  Replace(CForwardSlash, CBackSlash, s);
  if (s = '') or (s[1] <> CBackSlash) then
  begin
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;
  CZero := #0;
  CSemicolon := ':';
  CDoubleDot := '..';
  CDoubleBackslash := '\\';
  CDotEncosed := '\.\';
  if (Pos(CZero, s) > 0) or (Pos(CDoubleDot, s) > 0) or (Pos(CSemicolon, s) > 0)
    or (Pos(CDotEncosed, s) > 0) or // level #1 of protection from \.\
    (Pos(CDoubleBackslash, s) > 0) then
  begin
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;

  LocalFName := ExpandFileName(ParamStr1 + s);

  // Requests reach only expanded paths shorter than MAX_PATH bytes.
  if Length(LocalFName) >= MAX_PATH then
  begin
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;

  if not StrEnds(LocalFName, s) then // level #2 of protection from \.\
  begin
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;

  if not LocalFNameSafe(LocalFName) then
  begin
    Result := THttpResponseErrorCode.Create(403);
    Exit;
  end;

  CheckedURI := s;

  // Analyze file extension
  if LowerCase(Copy(d.URIPath, 2, Length(ScriptsPath) + 1)) = (ScriptsPath + '/')
  then
  begin
    if CgiFileOK then
      RunCGI
    else
      d.ErrorMsg := SysErrorMsg(GetLastError);
    MakeHeaders;
    Exit;
  end;

  if CheckedURI[Length(CheckedURI)] = '\' then
  begin
    IsCGI := False;
    LocalFName := FindRootFile(CheckedURI, IsCGI);
    if IsCGI then
    begin
      CgiFile := LocalFName;
      RunCGI;
      MakeHeaders;
      Exit;
    end;
  end
  else if ExtractFileExt(CheckedURI) = '' then
  begin
    Result := ReturnNewLocation(d.URIPath + '/', d);
    Exit;
  end;

  Result := OpenRequestedFile(LocalFName, thr, d);

end;

function HttpResponse(thr: THTTPServerThread; d: THTTPData)
  : TAbstractHttpResponseData;
begin
  Result := WebServerHttpResponse(thr, d);
  Exit;
end;

procedure THTTPServerThread.PrepareResponse(d: THTTPData);
var
  r: TAbstractHttpResponseData;
  rf: THttpResponseDataFileHandle absolute r;
  re: THttpResponseDataEntity absolute r;
  rc: THttpResponseErrorCode absolute r;
begin
  r := HttpResponse(Self, d);
  if r = nil then
    GlobalFail;
  if r is THttpResponseDataFileHandle then
  begin
    d.FHandle := rf.FHandle;
    d.TransferFile := True;
    d.ReportError := False;
    d.StatusCode := 200;
  end
  else if r is THttpResponseDataEntity then
  begin
    d.ResponseEntityHeader := re.FEntityHeader;
    d.ReportError := False;
    d.StatusCode := 200;
  end
  else if r is THttpResponseErrorCode then
  begin
    d.StatusCode := rc.FErrorCode;
  end
  else
    GlobalFail;
  FreeObject(r);
end;

procedure THTTPServerThread.Execute;
var
  FPOS: DWORD;
  i, j, val: Integer;
{$IFDEF LOGGING}
  logS: AnsiString;
{$ENDIF}
  s, z, k: AnsiString;
  d: THTTPData;
  AbortConnection, BadByte: Boolean;
  v, Actually: DWORD;
  ReqStart, Elapsed: DWORD;
  FirstRequest, GotRequestBytes, IdleClose: Boolean;
  CQuestion, CSemicolon: AnsiChar;
{$IFDEF CGI_ISINDEX_CMDLINE}
  CEqual, CZero: AnsiChar;
{$ENDIF}
begin

{$IFDEF BEHIND_TUNNEL}
  if recv(Socket.Handle, Socket.FAddr, 4, 0) <> 4 then
    Exit;
{$ENDIF}
  if not Socket.Handshake then
    Exit;

  RemoteAddr := AddrInet(Socket.FAddr);
  RemoteHost := GetHostNameByAddr(Socket.FAddr);

  FirstRequest := True;

  repeat
    AbortConnection := False;
    // Slowloris protection: each request has its own clock, started when
    // the server begins to wait for it. One clock for the whole connection
    // answered 408 as soon as the server began to wait for a request on a
    // persistent connection older than the limit.
    ReqStart := GetTickCount;
    GotRequestBytes := False;
    IdleClose := False;
    d := THTTPData.Create;
    d.StatusCode := 400;
    d.ReportError := True;
    d.ResponseGeneralHeader := TGeneralHeader.Create;
    if d.ResponseResponseHeader = nil then
      d.ResponseResponseHeader := TResponseHeader.Create;
    s := '';
    with d do
      repeat

        // Slowloris protection: the whole request must arrive within
        // CConnectionTimeoutSecs. The wait for the next bytes is bounded
        // by the time left, so the limit also ends a connection whose
        // client sends nothing; a check made only between blocking reads
        // never ran for such a client (GHSA-xw7w-f9v5-8xw7).
        Elapsed := GetTickCount - ReqStart;
        if (Elapsed >= CConnectionTimeoutSecs * 1000) or
          not Socket.WaitReadable(CConnectionTimeoutSecs * 1000 - Elapsed) then
        begin
          if FirstRequest or GotRequestBytes then
            StatusCode := 408 // Request Timeout
          else
            IdleClose := True;
          Break;
        end;

        j := Socket.Read(Buffer, CHTTPServerThreadBufSize);
        if (j <= 0) or (Socket.Status <> 0) then
          Break;
        GotRequestBytes := True;

        if not RequestCollector.Collect(Buffer, j) then
          Break;
        if not RequestCollector.CollectEntityBody then
          Continue;

        if not RequestCollector.Parsed then
        begin
          if not RequestCollector.LineAvail then
            Break;
          RequestCollector.Parsed := True;

          // Parse the request
          s := RequestCollector.GetNextLine;

          if not ProcessQuotes(s) then
            Break;

          GetWrdStrictUC(s, Method);
          if s = '' then
            Break;
          GetWrdStrict(s, RequestURI);
          if s = '' then
            Break;
          GetWrdStrict(s, HTTPVersion);
          if s <> '' then
            Break;

          // Parse HTTP version
          s := HTTPVersion;
          z := '';
          GetWrd(s, z, '/');
          if z <> 'HTTP' then
            Break;
          GetWrd(s, z, '.');
          if not DigitsOnly(s) or not DigitsOnly(z) then
            Break;
          if not _Val(z, HTTPVersionHi) then
            Break;
          if not _Val(s, HTTPVersionLo) then
            Break;

          s := '';
          z := '';

          while RequestCollector.LineAvail do
          begin
            s := RequestCollector.GetNextLine;
            if s = '' then
              Break;
            if Length(s) < 4 then
            begin
              ErrorMsg := 'Bad Header Line Length';
              Break;
            end;
            // Parse and validate each header line strictly to prevent
            // control-character and parser differential issues before CGI env mapping.
            if not ParseHeaderLineStrict(s, z, k) then
            begin
              StatusCode := 400;
              ErrorMsg := 'Malformed Header Line';
              Break;
            end;
            if not RequestGeneralHeader.Filter(z, k) and
              not RequestRequestHeader.Filter(z, k) and
              not RequestEntityHeader.Filter(z, k) then
            begin
              // New Feature !!!
            end;

            s := '';
            z := '';
            k := '';
          end;

          // RFC 9112 Section 3.3.1: a server that receives a request message
          // with a transfer coding it does not implement SHOULD respond with
          // 501 (Not Implemented). TinyWeb does not decode any transfer
          // coding (including "chunked"), so any non-empty Transfer-Encoding
          // value is treated as unsupported. Without this guard, a chunked
          // body is silently ignored and the chunk octets can be reinterpreted
          // as a subsequent pipelined request, enabling HTTP request smuggling.
          if RequestGeneralHeader.TransferEncoding <> '' then
          begin
            StatusCode := 501;
            Break;
          end;

          if RequestEntityHeader.Conflict or RequestGeneralHeader.Conflict then
          begin
            // RFC 9110/9112: 400 (Multiple Content-Length)
            StatusCode := 400;
            Break;
          end;

          if (s <> '') or (z <> '') then
            Break;
          val := 0;
          // A present Content-Length must parse even when its value is
          // empty; _Val rejects the empty string. Only a request that
          // never carried the header proceeds with length 0.
          if RequestEntityHeader.HasContentLength and
             (not _Val(RequestEntityHeader.ContentLength, val)) then
          begin
            // RFC 9110/9112: 400 (Malformed CL)
            StatusCode := 400;
            Break;
          end;
          RequestCollector.SetContentLength(val);
        end;

        if not RequestCollector.GotEntityBody then
          Continue;

        // process entity body
        RequestEntityHeader.CopyEntityBody(RequestCollector);

        FreeObject(RequestCollector);

        KeepAliveInRequest := UpperCase(RequestGeneralHeader.Connection)
          = 'KEEP-ALIVE';
        KeepAliveInReply := KeepAliveInRequest;

        if (Method <> 'GET') and (Method <> 'POST') and (Method <> 'HEAD') then
        begin
          StatusCode := 403;
          Break;
        end
        else
        begin

          // Parse URI
          s := RequestURI;
          CQuestion := '?';
          i := Pos(CQuestion, s);
          if i > 0 then
          begin
            URIQuery := CopyLeft(s, i + 1);
            DeleteLeft(s, i);
{$IFDEF CGI_ISINDEX_CMDLINE}
            CEqual := '=';
            if (Method <> 'POST') and (Pos(CEqual, URIQuery) = 0) then
            begin
              // ISINDEX-style query (no '=' sign) per RFC 3875 Section 4.4
              URIQueryParam := URIQuery;
              if not UnpackPchars(URIQueryParam) then
                Break;
              CZero := #0;
              if Pos(CZero, URIQueryParam) > 0 then
                Break;
{$IFDEF STRICT_CGI_PARAMS}
              // Whitelist validation: reject parameters with unsafe characters
              if not IsQueryParamSafe(URIQueryParam) then
              begin
                StatusCode := 400;
                Break;
              end;
{$ENDIF}
            end;
{$ENDIF}
          end;
          CSemicolon := ';';
          i := Pos(CSemicolon, s);
          if i > 0 then
          begin
            URIParams := CopyLeft(s, i + 1);
            DeleteLeft(s, i);
          end;
          if not UnpackPchars(s) then
            Break;
          BadByte := False;
          for i := 1 to Length(s) do
          begin
            if (Ord(s[i]) < 32) or (Ord(s[i]) = 127) then
            begin
              BadByte := True;
              Break;
            end;
          end;
          if BadByte then
          begin
            StatusCode := 400;
            Break;
          end;
          URIPath := s;

{$IFDEF LOGGING}
          AddRefererLog(EscapeForLog(d.RequestRequestHeader.Referer), EscapeForLog(d.URIPath));
          AddAgentLog(EscapeForLog(d.RequestRequestHeader.UserAgent));
{$ENDIF}
          PrepareResponse(d);

          Break;
        end;
      until False;

    if IdleClose then
    begin
      // A persistent connection stayed idle after a complete response: no
      // request is in progress, so the connection is closed without an
      // answer (RFC 9112 Section 9.5).
      FreeObject(d);
      Break;
    end;
    FirstRequest := False;

    // Send a response
    with d do
    begin
      if ResponseEntityHeader = nil then
        ResponseEntityHeader := TEntityHeader.Create;

      if TransferFile and (RequestRequestHeader.IfModifiedSince <> '') then
      begin
        Actually := StrToFileTime(RequestRequestHeader.IfModifiedSince);
        if (Actually <> INVALID_FILE_TIME) and
          (StrToFileTime(ResponseEntityHeader.LastModified) = Actually) then
        begin
          ZeroHandle(FHandle);
          TransferFile := False;
          StatusCode := 304;
          // RFC 9110 Section 15.4.5: a 304 response must not carry
          // content. ReportError stays False, because the error path
          // fabricates an HTML entity body for any response without one
          // and would attach it to this 304.
          ReportError := False;
        end;
      end;

      s := ResponseEntityHeader.CGIStatus;
      if s <> '' then
      begin
        k := s;
        z := '';
        GetWrd(k, z, ' ');
        v := Vl(z);
        if (v <> INVALID_VALUE) and (v < CMaxHttpStatusCode) and (v > 0) then
          StatusCode := v
        else
          StatusCode := 0;
        // Status code 200 was treated as error. Thanks to David Gommeren for pointing that out.
        if StatusCode <> 200 then
          ReportError := True;
      end
      else
      begin
        // Get Status Line
        for i := 0 to MaxStatusCodeIdx do
          if StatusCode = StatusCodes[i].Code then
          begin
            s := StatusCodes[i].Msg;
            Break;
          end;
        if s = '' then
          GlobalFail;
        if ErrorMsg = '' then
          ErrorMsg := s;
        s := ItoS(StatusCode) + ' ' + s;
      end;
      if ReportError then
      begin
        if StatusCode = 401 then
        begin
          if ResponseResponseHeader.IsNormalAuthenticateAfterEmptyUsernamePassword
          then
          begin
            // don't close connection on "Unauthorized" error if the username and password were emplty - a normal way of authenticate on http
          end
          else
          begin
            // invalid credentials - sleep from 0 to 5 seconds to prevent password checking
            Sleep(Random(5001));
            KeepAliveInReply := False;
          end;
        end
        else
        begin
          KeepAliveInReply := False;
        end;
        if ResponseEntityHeader.ContentType = '' then
          ResponseEntityHeader.ContentType := 'text/html';
        if ResponseEntityHeader.EntityBody = '' then
          ResponseEntityHeader.EntityBody := '<HTML>' + '<TITLE>' +
            HtmlEscape(s) + '</TITLE>' + '<BODY><H1>' + HtmlEscape(ErrorMsg) +
            '</H1></BODY>' + '</HTML>';
        ResponseEntityHeader.EntityLength :=
          Length(ResponseEntityHeader.EntityBody);
      end;

      ResponseEntityHeader.ContentLength :=
        ItoS(ResponseEntityHeader.EntityLength);

      if KeepAliveInReply then
        ResponseGeneralHeader.Connection := 'Keep-Alive'
      else
      begin
        if KeepAliveInRequest then
          ResponseGeneralHeader.Connection := 'Close';
      end;

      ResponseResponseHeader.Server := CServerName;

      if ReportError then
      begin
        i := -1
      end
      else
      begin
        i := ResponseEntityHeader.EntityLength;
      end;

{$IFDEF LOGGING}
      logS := EscapeForLog(Method) + ' ' + EscapeForLog(URIPath);
      if URIQuery <> '' then logS := LogS + '?' + EscapeForLog(URIQuery);
      AddAccessLog(EscapeForLog(RemoteHost), logS, EscapeForLog(HTTPVersion),
        EscapeForLog(d.AuthUser), StatusCode, i);
      Finalize(logS);
{$ENDIF}
      s := 'HTTP/1.0 ' + s + #13#10 + ResponseGeneralHeader.OutString +
        ResponseResponseHeader.OutString +
        ResponseEntityHeader.OutString + #13#10;

      // A client that stops reading, or reads too slowly, loses the
      // connection instead of holding it (GHSA-9c2f-h6pm-p76p).
      Socket.StartSendClock;

      if Method = 'HEAD' then
      begin
        // RFC 9110 Section 9.3.2, RFC 3875 Section 4.3.3: the GET header without
        // content, whether the answer is a file, CGI output or an error page.
        Socket.WriteStr(s);
        ZeroHandle(FHandle);
      end
      else if TransferFile then
      begin
        Socket.WriteStr(s);
        FPOS := 0;
        repeat
          Actually := 0;
          ReadFile(FHandle, Buffer, CHTTPServerThreadBufSize, Actually, nil);
          Inc(FPOS, Actually);
          if FPOS > FileNfo.Size then
            Break;
          if Actually = 0 then
            Break;
          Actually := Socket.Write(Buffer, Actually);
        until (FPOS = FileNfo.Size) or (Actually < CHTTPServerThreadBufSize) or
          (Socket.Status <> 0);
        if FPOS <> FileNfo.Size then
          AbortConnection := True;
        ZeroHandle(FHandle);
      end
      else
      begin
        s := s + ResponseEntityHeader.EntityBody;
        Socket.WriteStr(s);
      end;
      AbortConnection := AbortConnection or not KeepAliveInReply or
        (Socket.Status <> 0);
    end;
    FreeObject(d);
  until AbortConnection
end;

function TContentTypeColl.Compare(Key1, Key2: Pointer): Int64;
begin
  Compare := CompareStr(PAnsiString(Key1)^, PAnsiString(Key2)^);
end;

function TContentTypeColl.KeyOf(Item: Pointer): Pointer;
begin
  Result := @TContentType(Item).Extension;
end;

procedure GetContentTypes(const CBase, SubName: AnsiString; Swap: Boolean);
const
  ClassBufSize = CRegistryClassBufferSize;
var
  Buf: array [0 .. ClassBufSize] of AnsiChar;
  r: TContentType;
  s, z, T: AnsiString;
  ec, i: Integer;
  Key, SubKey, BufSize, // size of AnsiString buffer
  cSubKeys, // number of subkeys
  cchMaxSubkey, // longest subkey name length
  cchMaxClass, // longest class AnsiString length
  cValues, // number of value entries
  cchMaxValueName, // longest value name length
  cbMaxValueData, // longest value data length
  cbSecurityDescriptor: DWORD; // security descriptor length
  ftLastWriteTime: TFileTime; // last write time
begin
  Key := OpenRegKeyEx(CBase, KEY_QUERY_VALUE or KEY_ENUMERATE_SUB_KEYS);
  BufSize := ClassBufSize;
  ec := RegQueryInfoKeyA(Key, // handle of key to query
    @(Buf[0]), @BufSize, nil, @cSubKeys, @cchMaxSubkey, @cchMaxClass,
    @cValues, @cchMaxValueName, @cbMaxValueData, @cbSecurityDescriptor,
    @ftLastWriteTime);
  if ec <> ERROR_SUCCESS then
  begin
    RegCloseKey(Key);
    Exit
  end;
  for i := 0 to cSubKeys - 1 do
  begin
    BufSize := ClassBufSize;
    ec := RegEnumKeyExA(Key, i, Buf, BufSize, nil, nil,
      // address of buffer for class AnsiString
      nil, // address for size of class buffer
      @ftLastWriteTime);
    if ec <> ERROR_SUCCESS then
      Continue;
    SetString(s, Buf, BufSize);
    SubKey := OpenRegKey(CBase + '\' + s);
    if SubKey = INVALID_REGISTRY_KEY then
      Continue;
    z := ReadRegString(SubKey, SubName);
    RegCloseKey(SubKey);
    if Swap then
    begin
      T := s;
      s := z;
      z := T;
    end;
    z := LowerCase(CopyLeft(z, 2));
    if (z = '') or (s = '') then
      Continue;
    if ContentTypes.Search(@z, ec) then
      Continue;
    r := TContentType.Create;
    r.ContentType := s;
    r.Extension := z;
    ContentTypes.AtInsert(ec, r);
  end;
  RegCloseKey(Key);
end;

type
  TAdrB = packed record
    a, b, c, d: Byte;
  end;

function Adr2IntGet(const s: AnsiString; var CPos: Integer;
  var Error: Boolean): Byte;
var
  c: AnsiChar;
  r: Integer;
  err: Boolean;
begin
  Result := 0;
  if Error then
    Exit;
  err := False;
  r := Ord(s[CPos]) - 48;
  Inc(CPos);
  c := s[CPos];
  if (c >= '0') and (c <= '9') then
  begin
    r := r * 10 + (Ord(c) - 48);
    Inc(CPos);
    c := s[CPos];
    if (c >= '0') and (c <= '9') then
    begin
      r := r * 10 + (Ord(c) - 48);
      Inc(CPos)
    end
    else
      err := c <> '.';
  end
  else
    err := c <> '.';
  if (r > 255) or (err) then
  begin
    Error := True;
    Exit;
  end;
  Inc(CPos);
  Result := r;
end;

function _Adr2Int(const s: AnsiString): DWORD;
var
  CPos: Integer;
  Error: Boolean;
  a: TAdrB;
begin
  Error := False;
  CPos := 1;
  a.a := Adr2IntGet(s, CPos, Error);
  a.b := Adr2IntGet(s, CPos, Error);
  a.c := Adr2IntGet(s, CPos, Error);
  a.d := Adr2IntGet(s, CPos, Error);
  if Error then
    Result := DWORD(INADDR_NONE)
  else
    Result := PInteger(@a)^;
end;

function Adr2Int(const s: AnsiString): Integer;
begin
  Result := _Adr2Int(s + '.');
end;

function ParamStrAnsi(Param: Integer): AnsiString;
begin
  {$IFDEF FPC}
  Result := ParamStr(Param);
  {$ELSE}
  Result := UnicodeStringToRawByteString(ParamStr(Param), GetACP);
  {$ENDIF}
end;

var
  BindPort, BindAddr: DWORD;
  IsCGI: Boolean;

// Drops one trailing backslash; a $5C that is the trail byte of a
// double-byte character is part of a name and stays.
function DropTrailingBackslash(const s: AnsiString): AnsiString;
begin
  Result := s;
  if EndsWithBackslash(Result, CP_ACP) then
    Delete(Result, Length(Result), 1);
end;

// Startup argument expanded once, without a trailing backslash; a bare 'C:'
// means the drive root.
function ResolveWebRoot(const Arg: AnsiString): AnsiString;
begin
  Result := Arg;
  if (Length(Result) = 2) and (Result[1] in ['A' .. 'Z', 'a' .. 'z']) and
    (Result[2] = ':') then
    Result := Result + '\';
  Result := DropTrailingBackslash(ExpandFileName(Result));
end;

// True when Root starts with a drive letter and ':'; UNC and '\\?\' roots are
// unsupported because every served path must start that way.
function WebRootOnDrive(const Root: AnsiString): Boolean;
begin
  Result := (Length(Root) >= 2) and (Root[1] in ['A' .. 'Z', 'a' .. 'z']) and
    (Root[2] = ':');
end;

function GetHomeDir: Boolean;
var
  s: AnsiString;
  i, fa: DWORD;
begin
  Result := False;
  if ParamCount < 1 then
  begin
    ShowFailureBox('Path to home directory is absent!'#13#10 + CServerName +
      ' failed to start.');
    Exit;
  end;
  // The web root must be an existing directory on a drive letter.
  ParamStr1 := ResolveWebRoot(ParamStrAnsi(1));
  if (ParamStr1 <> '') and not WebRootOnDrive(ParamStr1) then
  begin
    ShowFailureBox('Home directory "' + ParamStrAnsi(1) +
      '" is not on a drive letter; UNC paths are not supported'#13#10 +
      CServerName + ' failed to start.');
    Exit;
  end;
  s := ParamStr1 + '\';
  fa := INVALID_FILE_ATTRIBUTES;
  if ParamStr1 <> '' then
    fa := GetFileAttributesA(@(s[1]));
  if (fa = INVALID_FILE_ATTRIBUTES) or ((fa and FILE_ATTRIBUTE_DIRECTORY) = 0)
  then
  begin
    ShowFailureBox('Home directory "' + ParamStrAnsi(1) +
      '" is not an existing directory'#13#10 + CServerName +
      ' failed to start.');
    Exit;
  end;
  // Without these final paths HandleServable has no reference, so startup
  // fails; a missing cgi-bin leaves ScriptsFinalPath empty.
  RootFinalPath := DropTrailingBackslash(GetFinalPathName(s));
  if RootFinalPath = '' then
  begin
    s := 'The final path of "' + ParamStr1 + '" cannot be resolved'#13#10 +
      'Reason: "' + SysErrorMsg(GetLastError) + '"'#13#10#13#10 + CServerName +
      ' failed to start';
    ShowFailureBox(s);
    Exit;
  end;
  s := ParamStr1 + '\' + ScriptsPath;
  ScriptsFinalPath := DropTrailingBackslash(GetFinalPathName(s));
  if (ScriptsFinalPath = '') and
    (GetFileAttributesA(@(s[1])) <> INVALID_FILE_ATTRIBUTES) then
  begin
    s := 'The final path of "' + s + '" cannot be resolved'#13#10 +
      'Reason: "' + SysErrorMsg(GetLastError) + '"'#13#10#13#10 + CServerName +
      ' failed to start';
    ShowFailureBox(s);
    Exit;
  end;
  s := FindRootFile('\', IsCGI);
  if not FileExists(s) then
  begin
    s := 'Access to "' + s + '" failed'#13#10'Reason: "' +
      SysErrorMsg(GetLastError) + '"'#13#10#13#10 + CServerName +
      ' failed to start';
    ShowFailureBox(s);
    Exit;
  end;
  BindPort := 80;
  BindAddr := _INADDR_ANY;
  if ParamCount > 1 then
  begin
    i := Vl(ParamStrAnsi(2));
    if i <> INVALID_VALUE then
      BindPort := i;
  end;
  if ParamCount > 2 then
  begin
    i := Adr2Int(ParamStrAnsi(3));
    if i <> INVALID_VALUE then
      BindAddr := i;
  end;
  Result := True;
end;

procedure ReadContentTypes;
begin
  ContentTypes := TContentTypeColl.Create;
  GetContentTypes('SOFTWARE\Classes\MIME\Database\Content Type',
    'Extension', False);
  GetContentTypes('SOFTWARE\Classes', 'Content Type', True);
end;

{$IFDEF LOGGING}

procedure InitLogs;
begin
  FAccessLog := 'access_log';
  FAgentLog := 'agent_log';
  FErrorLog := 'error_log';
  FRefererLog := 'referer_log';
  if not _LogOK(FAccessLog, HAccessLog) or not _LogOK(FAgentLog, HAgentLog) or
    not _LogOK(FErrorLog, HErrorLog) or not _LogOK(FRefererLog, HRefererLog)
  then
    GlobalFail;
  InitializeCriticalSection(CSAccessLog);
  InitializeCriticalSection(CSAgentLog);
  InitializeCriticalSection(CSErrorLog);
  InitializeCriticalSection(CSRefererLog);
  AccessLogFlusher := TFileFlusherThread.Create(HAccessLog, @CSAccessLog);
  AccessLogFlusher.Priority := tpLower;
  AccessLogFlusher.Suspended := False;
  AgentLogFlusher := TFileFlusherThread.Create(HAgentLog, @CSAgentLog);
  AgentLogFlusher.Priority := tpLower;
  AgentLogFlusher.Suspended := False;
  ErrorLogFlusher := TFileFlusherThread.Create(HErrorLog, @CSErrorLog);
  ErrorLogFlusher.Priority := tpLower;
  ErrorLogFlusher.Suspended := False;
  RefererLogFlusher := TFileFlusherThread.Create(HRefererLog, @CSRefererLog);
  RefererLogFlusher.Priority := tpLower;
  RefererLogFlusher.Suspended := False;
end;
{$ENDIF}

procedure InitReseterThread;
begin
  SocketsColl := TColl.Create;
  ResetterThread := TResetterThread.Create;
  ResetterThread.Suspended := False;
end;

procedure FreeDummyLibraries;
var
  i: Integer;
begin
  i := GetModuleHandle('OleAut32');
  if i <> 0 then
    FreeLibrary(i);
  i := GetModuleHandle('Ole32');
  if i <> 0 then
    FreeLibrary(i);
  i := GetModuleHandle('RPCRT4');
  if i <> 0 then
    FreeLibrary(i);
  i := GetModuleHandle('AdvAPI32');
  if i <> 0 then
    FreeLibrary(i);
  i := GetModuleHandle('GDI32');
  if i <> 0 then
    FreeLibrary(i);
  i := GetModuleHandle('COMCTL32');
  if i <> 0 then
    FreeLibrary(i);
  i := GetModuleHandle('USER32');
  if i <> 0 then
    FreeLibrary(i);
end;


type
  TSetProcessWorkingSetSizeFunc = function(hProcess: THandle;
    dwMinimumWorkingSetSize, dwMaximumWorkingSetSize: SIZE_T): BOOL; stdcall;

var
  FSetProcessWorkingSetSize: TSetProcessWorkingSetSizeFunc;

procedure FreeWorkingSetMemory;
var
  P: Pointer;
begin
  if not Assigned(FSetProcessWorkingSetSize) then
  begin
    P := GetProcAddress(GetModuleHandle(kernel32), 'SetProcessWorkingSetSize');
    FSetProcessWorkingSetSize := TSetProcessWorkingSetSizeFunc(P);
  end;
  if Assigned(FSetProcessWorkingSetSize) then
  begin
    FSetProcessWorkingSetSize(GetCurrentProcess, SIZE_T(-1), SIZE_T(-1));
  end;
end;

type
  TWndMethod = procedure(var Message: TMessage) of object;

const
  InstanceCount = 313;

  { Object instance management }

type
  PObjectInstance = ^TObjectInstance;

  TObjectInstance = packed record
    Code: Byte;
    Offset: Integer;
    case Integer of
      0:
        (Next: PObjectInstance);
      1:
        (Method: TWndMethod);
  end;

type
  PInstanceBlock = ^TInstanceBlock;

  TInstanceBlock = packed record
    Next: PInstanceBlock;
    Code: array [1 .. 2] of Byte;
    WndProcPtr: Pointer;
    Instances: array [0 .. InstanceCount] of TObjectInstance;
  end;

var
  InstBlockList: PInstanceBlock;
  InstFreeList: PObjectInstance;

{$IFDEF FPC}
{$ASMMODE Intel}
{$ENDIF}
  { Standard window procedure }
  { In    ECX = Address of method pointer }
  { Out   EAX = Result }

function StdWndProc(Window: HWND; Message, WParam: Longint; LParam: Longint)
  : Longint; stdcall; assembler;
asm
  XOR     EAX,EAX
  PUSH    EAX
  PUSH    LParam
  PUSH    WParam
  PUSH    Message
  MOV     EDX,ESP
  MOV     EAX,[ECX].Longint[4]
  CALL    [ECX].Pointer
  ADD     ESP,12
  POP     EAX
end;

{ Allocate an object instance }

function CalcJmpOffset(Src, Dest: Pointer): NativeInt;
var
  sofs, dofs: Int64;
begin
  sofs := NativeUInt(Dest);
  dofs := NativeUInt(Src);
  Result := sofs - (dofs + 5);
end;

function MakeObjectInstance(Method: TWndMethod): Pointer;
const
  BlockCode: array [1 .. 2] of Byte = ($59, { POP ECX }
    $E9); { JMP StdWndProc }
  PageSize = 4096;
var
  Block: PInstanceBlock;
  Instance: PObjectInstance;
begin
  if InstFreeList = nil then
  begin
    Block := VirtualAlloc(nil, PageSize, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    Block^.Next := InstBlockList;
    Move(BlockCode, Block^.Code, SizeOf(BlockCode));
    Block^.WndProcPtr := Pointer(CalcJmpOffset(@Block^.Code[2], @StdWndProc));
    Instance := @(Block^.Instances[0]);
    repeat
      Instance^.Code := $E8; { CALL NEAR PTR Offset }
      Instance^.Offset := CalcJmpOffset(Instance, @Block^.Code);
      Instance^.Next := InstFreeList;
      InstFreeList := Instance;
      Inc(NativeInt(Instance), SizeOf(TObjectInstance));
    until Int64(NativeUInt(Instance)) - Int64(NativeUInt(Block)) >= SizeOf(TInstanceBlock);
    InstBlockList := Block;
  end;
  Result := InstFreeList;
  Instance := InstFreeList;
  InstFreeList := Instance^.Next;
  Instance^.Method := Method;
end;

{ Free an object instance }

procedure FreeObjectInstance(ObjectInstance: Pointer);
begin
  if ObjectInstance <> nil then
  begin
    PObjectInstance(ObjectInstance)^.Next := InstFreeList;
    InstFreeList := ObjectInstance;
  end;
end;

var
  UtilWindowClass: TWndClass = (
    style: 0;
    lpfnWndProc: @DefWindowProc;
    cbClsExtra: 0;
    cbWndExtra: 0;
    hInstance: 0;
    hIcon: 0;
    hCursor: 0;
    hbrBackground: 0;
    lpszMenuName: nil;
    lpszClassName: 'TPUtilWindow'
  );

function AllocateHWnd(Method: TWndMethod): HWND;
var
  TempClass: TWndClass;
  ClassRegistered: Boolean;
begin
  UtilWindowClass.hInstance := hInstance;
  UtilWindowClass.lpfnWndProc := @DefWindowProc;
  FillChar(TempClass, SizeOf(TempClass), 0);
  ClassRegistered := GetClassInfo(hInstance, UtilWindowClass.lpszClassName,
    TempClass);
  if not ClassRegistered or ({$IFDEF FPC_DELPHI}@{$ENDIF}TempClass.lpfnWndProc
    <> @DefWindowProc) then
  begin
    if ClassRegistered then
      Windows.UnregisterClass(UtilWindowClass.lpszClassName, hInstance);
    Windows.RegisterClass(UtilWindowClass);
  end;
  Result := CreateWindowEx(WS_EX_TOOLWINDOW, UtilWindowClass.lpszClassName,
    '', WS_POPUP { !0 } , 0, 0, 0, 0, 0, 0, hInstance, nil);
  if Assigned(Method) then
    SetWindowLong(Result, GWL_WNDPROC, LONG(MakeObjectInstance(Method)));
end;

procedure DeallocateHWnd(Wnd: HWND);
var
  DefAddr, Instance: Pointer;
begin
  Instance := Pointer(GetWindowLong(Wnd, GWL_WNDPROC));
  DestroyWindow(Wnd);
  DefAddr := @DefWindowProc;
  if Instance <> DefAddr then
    FreeObjectInstance(Instance);
end;

type
  TWndProc = class
    Handle: THandle;
    procedure WndProc(var M: TMessage);
    destructor Destroy; override;
  end;

destructor TWndProc.Destroy;
begin
  DeallocateHWnd(Handle);
  inherited Destroy;
end;

var
  Leave: Boolean;

procedure TWndProc.WndProc(var M: TMessage);
begin
  if M.Msg = WM_QUIT then
    Leave := True;
  M.Result := DefWindowProc(Handle, M.Msg, M.WParam, M.LParam);
end;

type
  TMainThread = class(TThread)
    procedure Execute; override;
  end;

var
  ServerSocketHandle: WinSock.TSocket;

procedure MainLoop;
var
  j, err: Integer;
  NewSocketHandle: WinSock.TSocket;
  NewSocket: TSocket;
  NewThread: THTTPServerThread;
  WData: TWSAData;
  Addr: TSockAddr;
  s: AnsiString;
begin
  Leave := False;
  FillChar(WData, SizeOf(WData), 0);
  err := WSAStartup(MakeWord(1, 1), WData);
  if err <> 0 then
  begin
    s := 'Failed to initialize WinSocket,error #' + ItoS(err);
    ShowFailureBox(s);
    Halt;
  end;
  ServerSocketHandle := Socket(PF_INET, SOCK_STREAM, IPPROTO_TCP);
  if ServerSocketHandle = INVALID_SOCKET then
  begin
    s := 'Failed to create a socket, Error #' + ItoS(WSAGetLastError);
    ShowFailureBox(s);
    Halt;
  end;

  Addr.sin_family := AF_INET;
  Addr.sin_port := htons(BindPort);
  Addr.sin_addr.s_addr := BindAddr;
  if bind(ServerSocketHandle, Addr, SizeOf(Addr)) = SOCKET_ERROR then
  begin
    MessageBeep(MB_ICONEXCLAMATION);
{$IFDEF LOGGING}
    AddErrorLog('Failed to bind the socket, port #' + ItoS(BindPort) +
      ', address=' + AddrInet(BindAddr) + ', error #' + ItoS(WSAGetLastError)
      + '.'#13#10#13#10 +
      'Probable reason is that another daemon is already running on the same port ('
      + ItoS(BindPort) + ').');
{$ENDIF}
    Halt;
  end;

  InitReseterThread;

  listen(ServerSocketHandle, 100);

  FreeDummyLibraries;
  FreeWorkingSetMemory;

  repeat
    j := SizeOf(Addr);
{$IFDEF VER90}
    NewSocketHandle := Accept(ServerSocketHandle, Addr, j);
{$ELSE}
    NewSocketHandle := Accept(ServerSocketHandle, @Addr, @j);
{$ENDIF}
    if NewSocketHandle = INVALID_SOCKET then
      Break;

    if Leave then
      Break;

    NewSocket := TSocket.Create;
    NewSocket.Handle := NewSocketHandle;
    NewSocket.FAddr := Addr.sin_addr.s_addr;
    NewSocket.FPort := Addr.sin_port;
    if not NewSocket.SetSendTimeout(CSendTimeoutMs) or not NewSocket.Startup then
      FreeObject(NewSocket)
    else
    begin
      SocketsColl.Enter;

      // Stop accepting connection if limit is reached
      if SocksCount >= CMaxConnections then
      begin
        SocketsColl.Leave;
        FreeObject(NewSocket); // TSocket.Destroy closes NewSocketHandle
        Continue;
      end;

      if SocksCount = 0 then
      begin
        ResetterThread.TimeToSleep := SleepQuant;
        SetEvent(ResetterThread.oSleep);
      end;
      Inc(SocksCount);
      NewSocket.Counted := True;
      SocketsColl.Leave;
      NewThread := THTTPServerThread.Create;
      NewThread.FreeOnTerminate := True;
      NewThread.Socket := NewSocket;
      NewSocket.RegisterSelf;
      NewThread.Resume;
    end;
  until False;
  if ServerSocketHandle <> INVALID_SOCKET then
    CloseSocket(ServerSocketHandle);
end;

procedure MessageLoop;
var
  M: TMsg;
  WP: TWndProc;
begin
  WP := TWndProc.Create;
  WP.Handle := AllocateHWnd({$IFDEF FPC_OBJFPC}@{$ENDIF}WP.WndProc);
  repeat
    FillChar(M, SizeOf(M), 0);
    GetMessage(M, 0, 0, 0);
    case
      M.Message of
        0,
        WM_QUIT:
        begin
          Leave := True;
          Break;
        end;
      else
        begin
          TranslateMessage(M);
          DispatchMessage(M);
        end;
    end;
  until Leave;
  WP.Free;
end;

procedure ComeOn;
var
  i: Integer;
  MainThread: TMainThread;
begin
{$IFDEF ODBC}
  InitializeCriticalSection(OdbcCS);
{$ENDIF}
  // --- Initialize xBase Module
  {$IFDEF DEBUG}
  xBaseSelfTest;
  {$ENDIF}

  xBaseInit;

  InitializeCriticalSection(CgiSpawnCS);
  CgiTimeoutMs :=
    ParseCgiTimeoutSecs(GetEnvVariable('TINYWEB_CGI_TIMEOUT')) * 1000;

  ExecutableCache := TExecutableCacheColl.Create;
  ExecutableCache.Enter;
  ExecutableCache.Leave;

  RootCacheColl := TRootCacheColl.Create;
  RootCacheColl.Enter;
  RootCacheColl.Leave;

  // --- Get and validate a home directory
  if not GetHomeDir then
    Exit;

  // --- Read content types from registry and associate with file extensions
  ReadContentTypes;

  // --- Open log files and initialize semaphores
{$IFDEF LOGGING}
  InitLogs;
{$ENDIF}
  // --- Perform main loop
  MainThread := TMainThread.Create(True);
  MainThread.Suspended := False;

  MessageLoop;

  // Non-debug version never exits :-)


{$IFDEF LOGGING}
  AccessLogFlusher.Priority := tpHigher; // to make it terminate faster
  AccessLogFlusher.Terminate;
  AccessLogFlusher.Signal;
  AgentLogFlusher.Priority := tpHigher;
  AgentLogFlusher.Terminate;
  AgentLogFlusher.Signal;
  ErrorLogFlusher.Priority := tpHigher;
  ErrorLogFlusher.Terminate;
  ErrorLogFlusher.Signal;
  RefererLogFlusher.Priority := tpHigher;
  RefererLogFlusher.Terminate;
  RefererLogFlusher.Signal;
{$ENDIF}

  CloseSocket(ServerSocketHandle);
  ServerSocketHandle := INVALID_SOCKET;

  MainThread.Terminate;
  MainThread.WaitFor;
  FreeObject(MainThread);

  ResetterThread.Terminate;
  SetEvent(ResetterThread.oSleep);
  SocketsColl.Enter;
  for i := 0 to SocketsColl.Count - 1 do
    shutdown(TSocket(SocketsColl[i]).Handle, 2);
  SocketsColl.Leave;
  while SocketsColl.Count > 0 do
    Sleep(CShutdownSleepMs);
  ResetterThread.TimeToSleep := SleepQuant;
  SetEvent(ResetterThread.oSleep);
  WaitForSingleObject(ResetterThread.Handle, INFINITE);
  FreeObject(ResetterThread);
  FreeObject(SocketsColl);
  FreeObject(ContentTypes);
  xBaseDone;
{$IFDEF LOGGING}
  AccessLogFlusher.WaitFor;
  FreeObject(AccessLogFlusher);
  AgentLogFlusher.WaitFor;
  FreeObject(AgentLogFlusher);
  ErrorLogFlusher.WaitFor;
  FreeObject(ErrorLogFlusher);
  RefererLogFlusher.WaitFor;
  FreeObject(RefererLogFlusher);
  CloseHandle(HAccessLog);
  CloseHandle(HAgentLog);
  CloseHandle(HErrorLog);
  CloseHandle(HRefererLog);
  DeleteCriticalSection(CSAccessLog);
  DeleteCriticalSection(CSAgentLog);
  DeleteCriticalSection(CSErrorLog);
  DeleteCriticalSection(CSRefererLog);
{$ENDIF}
end;

{ TMsgThread }

{ TMainThread }

procedure TMainThread.Execute;
begin
  MainLoop;
end;

end.

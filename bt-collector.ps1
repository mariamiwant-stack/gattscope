#Requires -Version 5.1
<#
  bt-collector.ps1 — сборщик Bluetooth-событий для локальной панели.
  Пишет NDJSON в stdout: по одной JSON-строке на событие.
  Рассчитан на запуск из bt-server.js.
#>
[CmdletBinding()]
param(
    [int]$PollMs = 1000,
    [int]$BleDrainMs = 120
)

$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = [Console]::OutputEncoding

function Emit {
    param($Obj)
    try {
        $json = $Obj | ConvertTo-Json -Compress -Depth 8
        [Console]::Out.WriteLine($json)
        [Console]::Out.Flush()
    } catch {
    }
}

function Ms { return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }

Add-Type -AssemblyName System.Runtime.WindowsRuntime
Add-Type -TypeDefinition @"
using System;
using System.Collections.Concurrent;
using System.Linq.Expressions;
using System.Reflection;

public static class BtBridge
{
    public static ConcurrentQueue<object[]> Events = new ConcurrentQueue<object[]>();

    public static bool Subscribe(object target, string addMethod)
    {
        try
        {
            MethodInfo m = target.GetType().GetMethod(addMethod);
            if (m == null) return false;
            Type dt = m.GetParameters()[0].ParameterType;
            MethodInfo invoke = dt.GetMethod("Invoke");
            ParameterInfo[] ps = invoke.GetParameters();
            ParameterExpression[] pars = new ParameterExpression[ps.Length];
            for (int i = 0; i < ps.Length; i++) pars[i] = Expression.Parameter(ps[i].ParameterType, "p" + i);
            MethodInfo enqueue = typeof(BtBridge).GetMethod("Enqueue");
            MethodCallExpression body = Expression.Call(enqueue, Expression.Convert(pars[0], typeof(object)), Expression.Convert(pars[1], typeof(object)));
            Delegate handler = Expression.Lambda(dt, body, pars).Compile();
            m.Invoke(target, new object[] { handler });
            return true;
        }
        catch { return false; }
    }

    public static void Enqueue(object sender, object args) { Events.Enqueue(new object[] { sender, args }); }
}
"@

$script:BleWatcher = $null
$script:BleOk = $false
$script:ToArray = $null

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class AudioMeter
{
    [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
    private class MMDeviceEnumerator { }

    [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceEnumerator
    {
        int NotImpl1();
        int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice ppDevice);
    }

    [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDevice
    {
        int Activate(ref Guid iid, int dwClsCtx, IntPtr pActivationParams, [MarshalAs(UnmanagedType.IUnknown)] out object ppInterface);
        int OpenPropertyStore(int stgmAccess, out IPropertyStore ppProperties);
        int GetId([MarshalAs(UnmanagedType.LPWStr)] out string ppstrId);
        int GetState(out int pdwState);
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore
    {
        int GetCount(out int cProps);
        int GetAt(int iProp, out PROPERTYKEY pkey);
        int GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
        int SetValue(ref PROPERTYKEY key, ref PROPVARIANT propvar);
        int Commit();
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROPERTYKEY { public Guid fmtid; public int pid; }

    [StructLayout(LayoutKind.Explicit)]
    private struct PROPVARIANT
    {
        [FieldOffset(0)] public short vt;
        [FieldOffset(8)] public IntPtr pointerValue;
    }

    [ComImport, Guid("C02216F6-8C67-4B5B-9D00-D008E73E0064"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioMeterInformation
    {
        int GetPeakValue(out float pfPeak);
    }

    public static float Peak(out string name)
    {
        name = "";
        var enumerator = (IMMDeviceEnumerator)new MMDeviceEnumerator();
        IMMDevice device;
        enumerator.GetDefaultAudioEndpoint(0, 1, out device);

        try
        {
            IPropertyStore store;
            device.OpenPropertyStore(0, out store);
            var key = new PROPERTYKEY { fmtid = new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), pid = 14 };
            PROPVARIANT pv;
            store.GetValue(ref key, out pv);
            if (pv.vt == 31 && pv.pointerValue != IntPtr.Zero)
                name = Marshal.PtrToStringUni(pv.pointerValue);
        }
        catch { }

        Guid iid = typeof(IAudioMeterInformation).GUID;
        object obj;
        device.Activate(ref iid, 23, IntPtr.Zero, out obj);
        var meter = (IAudioMeterInformation)obj;
        float peak;
        meter.GetPeakValue(out peak);
        return peak;
    }
}
"@

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class AudioLoop
{
    const int AUDCLNT_SHAREMODE_SHARED = 0;
    const int AUDCLNT_STREAMFLAGS_LOOPBACK = 0x00020000;
    const int AUDCLNT_BUFFERFLAGS_SILENT = 0x2;

    [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
    class MMDeviceEnumerator { }

    [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IMMDeviceEnumerator
    {
        int EnumAudioEndpoints(int dataFlow, int stateMask, out IntPtr devices);
        int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice device);
    }

    [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IMMDevice
    {
        int Activate(ref Guid iid, int clsCtx, IntPtr activationParams, [MarshalAs(UnmanagedType.IUnknown)] out object ppInterface);
        int OpenPropertyStore(int stgm, out IPropertyStore store);
        int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id);
        int GetState(out int state);
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore
    {
        int GetCount(out int c);
        int GetAt(int i, out PROPERTYKEY k);
        int GetValue(ref PROPERTYKEY k, out PROPVARIANT v);
        int SetValue(ref PROPERTYKEY k, ref PROPVARIANT v);
        int Commit();
    }

    [StructLayout(LayoutKind.Sequential)] public struct PROPERTYKEY { public Guid fmtid; public int pid; }
    [StructLayout(LayoutKind.Explicit)] struct PROPVARIANT { [FieldOffset(0)] public short vt; [FieldOffset(8)] public IntPtr p; }

    [StructLayout(LayoutKind.Sequential, Pack = 2)]
    struct WAVEFORMATEX
    {
        public ushort wFormatTag;
        public ushort nChannels;
        public uint nSamplesPerSec;
        public uint nAvgBytesPerSec;
        public ushort nBlockAlign;
        public ushort wBitsPerSample;
        public ushort cbSize;
    }

    [ComImport, Guid("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IAudioClient
    {
        int Initialize(int shareMode, int streamFlags, long bufferDuration, long periodicity, IntPtr format, ref Guid sessionGuid);
        int GetBufferSize(out uint frames);
        int GetStreamLatency(out long latency);
        int GetCurrentPadding(out uint padding);
        int IsFormatSupported(int shareMode, IntPtr format, out IntPtr closest);
        int GetMixFormat(out IntPtr format);
        int GetDevicePeriod(out long def, out long min);
        int Start();
        int Stop();
        int Reset();
        int SetEventHandle(IntPtr h);
        int GetService(ref Guid iid, [MarshalAs(UnmanagedType.IUnknown)] out object svc);
    }

    [ComImport, Guid("C8ADBD64-E71E-48a0-A4DE-185C395CD317"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IAudioCaptureClient
    {
        int GetBuffer(out IntPtr data, out uint frames, out uint flags, out ulong devPos, out ulong qpcPos);
        int ReleaseBuffer(uint frames);
        int GetNextPacketSize(out uint frames);
    }

    static IAudioClient _client;
    static IAudioCaptureClient _capture;
    static int _channels;
    static int _bits;
    static string _name = "";
    static bool _initialized = false;

    const int N = 1024;
    static float[] _ring = new float[N];
    static int _ringPos = 0;

    public static string Name { get { return _name; } }

    static void Close()
    {
        try { if (_client != null) _client.Stop(); } catch { }
        _capture = null;
        _client = null;
        _initialized = false;
    }

    public static bool Start()
    {
        Close();
        try
        {
            var en = (IMMDeviceEnumerator)new MMDeviceEnumerator();
            IMMDevice dev;
            en.GetDefaultAudioEndpoint(0, 1, out dev);

            try
            {
                IPropertyStore st;
                dev.OpenPropertyStore(0, out st);
                var k = new PROPERTYKEY { fmtid = new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), pid = 14 };
                PROPVARIANT pv;
                st.GetValue(ref k, out pv);
                if (pv.vt == 31 && pv.p != IntPtr.Zero) _name = Marshal.PtrToStringUni(pv.p);
            }
            catch { _name = ""; }

            Guid iidClient = typeof(IAudioClient).GUID;
            object oc;
            dev.Activate(ref iidClient, 23, IntPtr.Zero, out oc);
            _client = (IAudioClient)oc;

            IntPtr fmtPtr;
            _client.GetMixFormat(out fmtPtr);
            var fmt = (WAVEFORMATEX)Marshal.PtrToStructure(fmtPtr, typeof(WAVEFORMATEX));
            _channels = fmt.nChannels;
            _bits = fmt.wBitsPerSample;

            Guid sess = Guid.Empty;
            int hr = _client.Initialize(AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 0, 0, fmtPtr, ref sess);
            if (hr != 0)
                hr = _client.Initialize(AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 10000000, 0, fmtPtr, ref sess);
            if (hr != 0) return false;

            Guid iidCap = typeof(IAudioCaptureClient).GUID;
            object capObj;
            _client.GetService(ref iidCap, out capObj);
            _capture = (IAudioCaptureClient)capObj;

            _client.Start();
            _initialized = true;
            return true;
        }
        catch { return false; }
    }

    public static float Snapshot(out float rms, out float[] bands)
    {
        rms = 0;
        bands = new float[32];
        if (!_initialized && !Start()) return 0;

        float peak = 0;
        double sum = 0;
        long count = 0;

        try
        {
            uint packet;
            while (_capture.GetNextPacketSize(out packet) == 0 && packet > 0)
            {
                IntPtr data;
                uint frames;
                uint flags;
                ulong a, b;
                if (_capture.GetBuffer(out data, out frames, out flags, out a, out b) != 0) break;

                bool silent = (flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0;
                if (!silent && frames > 0)
                {
                    if (_bits == 32)
                    {
                        int total = (int)frames * _channels;
                        float[] buf = new float[total];
                        Marshal.Copy(data, buf, 0, total);
                        for (int i = 0; i < frames; i++)
                        {
                            float v = 0;
                            for (int c = 0; c < _channels; c++) v += buf[i * _channels + c];
                            v /= _channels;
                            _ring[_ringPos] = v;
                            _ringPos = (_ringPos + 1) % N;
                            float av = Math.Abs(v);
                            if (av > peak) peak = av;
                            sum += v * v;
                            count++;
                        }
                    }
                    else if (_bits == 16)
                    {
                        int total = (int)frames * _channels;
                        short[] buf = new short[total];
                        Marshal.Copy(data, buf, 0, total);
                        for (int i = 0; i < frames; i++)
                        {
                            float v = 0;
                            for (int c = 0; c < _channels; c++) v += buf[i * _channels + c] / 32768f;
                            v /= _channels;
                            _ring[_ringPos] = v;
                            _ringPos = (_ringPos + 1) % N;
                            float av = Math.Abs(v);
                            if (av > peak) peak = av;
                            sum += v * v;
                            count++;
                        }
                    }
                }
                _capture.ReleaseBuffer(frames);
            }
        }
        catch
        {
            _initialized = false;
        }

        if (count > 0) rms = (float)Math.Sqrt(sum / count);
        bands = ComputeBands();
        return peak;
    }

    static float[] ComputeBands()
    {
        double[] re = new double[N];
        double[] im = new double[N];
        for (int i = 0; i < N; i++)
        {
            int idx = (_ringPos + i) % N;
            double w = 0.5 - 0.5 * Math.Cos(2 * Math.PI * i / (N - 1));
            re[i] = _ring[idx] * w;
            im[i] = 0;
        }
        Fft(re, im);
        float[] bands = new float[32];
        int half = N / 2;
        for (int b = 0; b < 32; b++)
        {
            int start = (int)Math.Floor(Math.Pow(half, (double)b / 32));
            int end = (int)Math.Floor(Math.Pow(half, (double)(b + 1) / 32));
            if (end <= start) end = start + 1;
            double s = 0;
            for (int i = start; i < end && i < half; i++) s += Math.Sqrt(re[i] * re[i] + im[i] * im[i]);
            double v = s / Math.Max(1, end - start);
            v = v / (N * 0.25);
            double db = 20 * Math.Log10(v + 1e-9);
            bands[b] = (float)Math.Max(0, Math.Min(1, (db + 90) / 90));
        }
        return bands;
    }

    static void Fft(double[] re, double[] im)
    {
        int n = re.Length;
        for (int i = 1, j = 0; i < n; i++)
        {
            int bit = n >> 1;
            for (; (j & bit) != 0; bit >>= 1) j ^= bit;
            j ^= bit;
            if (i < j) { var t = re[i]; re[i] = re[j]; re[j] = t; var u = im[i]; im[i] = im[j]; im[j] = u; }
        }
        for (int len = 2; len <= n; len <<= 1)
        {
            double ang = -2 * Math.PI / len;
            double wr = Math.Cos(ang), wi = Math.Sin(ang);
            for (int i = 0; i < n; i += len)
            {
                double cr = 1, ci = 0;
                for (int j = 0; j < len / 2; j++)
                {
                    int u = i + j, v = i + j + len / 2;
                    double tr = re[v] * cr - im[v] * ci;
                    double ti = re[v] * ci + im[v] * cr;
                    re[v] = re[u] - tr; im[v] = im[u] - ti;
                    re[u] += tr; im[u] += ti;
                    double ncr = cr * wr - ci * wi;
                    ci = cr * wi + ci * wr;
                    cr = ncr;
                }
            }
        }
    }
}
"@

$script:LastAudioEmit = [datetime]::MinValue

function Poll-Audio {
    $now = Get-Date
    if (($now - $script:LastAudioEmit).TotalMilliseconds -lt 160) { return }
    $script:LastAudioEmit = $now
    try {
        $rms = 0.0
        $bands = $null
        $peak = [AudioLoop]::Snapshot([ref]$rms, [ref]$bands)
        $name = [AudioLoop]::Name
        if ($name) {
            $b = @()
            foreach ($x in @($bands)) { $b += [math]::Round([double]$x, 3) }
            Emit @{
                type = 'audio_level'
                ts = (Ms)
                device = $name
                peak = [math]::Round([double]$peak, 4)
                rms = [math]::Round([double]$rms, 4)
                bands = $b
            }
        }
    } catch {
    }
}

$script:ProfileNames = @{
    '1101' = 'SPP'; '1105' = 'OBEX Object Push'; '1106' = 'OBEX File Transfer'
    '1108' = 'Headset'; '110a' = 'A2DP Source'; '110b' = 'A2DP Sink'
    '110c' = 'AVRCP Target'; '110e' = 'AVRCP Controller'
    '111e' = 'Handsfree'; '111f' = 'Handsfree AG'; '112d' = 'SIM Access'
    '112f' = 'Phonebook Access'; '1132' = 'Message Access'
    '1200' = 'PnP Information'; '1800' = 'Generic Access'; '1801' = 'Generic Attribute'
    '180a' = 'Device Information'; '180f' = 'Battery Service'
    '1844' = 'Audio Input'; '1845' = 'Volume'; '184d' = 'Media Control'; '184f' = 'Media'
    'fd9a' = 'Vendor Service'; '3333' = 'Vendor Service'
}

$script:CompanyNames = @{
    6 = 'Microsoft'; 15 = 'Broadcom'; 29 = 'Qualcomm'; 76 = 'Apple'
    117 = 'Samsung'; 224 = 'Google'
}

function Resolve-Mac {
    param([string]$InstanceId)
    if ($InstanceId -match 'DEV_([0-9A-Fa-f]{12})') {
        return ($Matches[1].ToUpper() -replace '(..)(?!$)', '$1:')
    }
    if ($InstanceId -match '&([0-9A-Fa-f]{12})(?:_|$)') {
        return ($Matches[1].ToUpper() -replace '(..)(?!$)', '$1:')
    }
    return $null
}

function Get-PnpSnapshot {
    $devs = @()
    $devs += @(Get-PnpDevice -PresentOnly -Class 'Bluetooth' -ErrorAction SilentlyContinue)
    $devs += @(Get-PnpDevice -PresentOnly -Class 'BTHLEDevice' -ErrorAction SilentlyContinue)
    $devs += @(Get-PnpDevice -PresentOnly -Class 'BTHENUM' -ErrorAction SilentlyContinue)

    $groups = @{}
    foreach ($d in $devs) {
        if (-not $d -or -not $d.InstanceId) { continue }
        if ($d.InstanceId -like 'USB\*') { continue }
        if ($d.InstanceId -like 'BTH\MS_*') { continue }
        if ($d.FriendlyName -match 'Enumerator|RFCOMM|Personal Area Network|Protocol TDI|Device Identification Service|Bluetooth Adapter') { continue }

        $mac = Resolve-Mac $d.InstanceId
        if (-not $mac) { continue }

        if (-not $groups.ContainsKey($mac)) {
            $groups[$mac] = @{
                names = New-Object System.Collections.ArrayList
                instances = New-Object System.Collections.ArrayList
                cls = [string]$d.Class
                status = [string]$d.Status
                instanceId = $d.InstanceId
            }
        }
        [void]$groups[$mac].names.Add([string]$d.FriendlyName)
        [void]$groups[$mac].instances.Add($d.InstanceId)
    }

    $result = @{}
    foreach ($k in $groups.Keys) {
        $g = $groups[$k]
        $clean = @($g.names | Where-Object { $_ -and $_ -notmatch 'Transport|Service|Enumerator|Identification' } | Sort-Object Length)
        $name = if ($clean.Count -gt 0) { $clean[0] } else { (@($g.names | Sort-Object Length) | Select-Object -First 1) }
        $result[$k] = [pscustomobject]@{
            mac = $k
            name = $name
            cls = $g.cls
            status = $g.status
            instanceId = $g.instanceId
            instances = @($g.instances)
        }
    }
    return $result
}

function Get-ProfilesFromInstances {
    param($Instances)
    $out = @()
    foreach ($sid in @($Instances)) {
        if ($sid -match '\{([0-9a-fA-F]{8})-') {
            $short = $Matches[1].Substring(4, 4).ToLower()
            $nm = $script:ProfileNames[$short]
            if ($nm -and ($out -notcontains $nm)) { $out += $nm }
        }
    }
    return $out
}

function Emit-DeviceInfo {
    param($Device)
    Emit @{
        type = 'device_info'
        ts = (Ms)
        mac = $Device.mac
        name = $Device.name
        class = $Device.cls
        status = $Device.status
        profiles = @(Get-ProfilesFromInstances -Instances $Device.instances)
        instanceId = $Device.instanceId
        instances = @($Device.instances)
    }
}

function Get-AudioSnapshot {
    $set = @{}
    foreach ($d in @(Get-PnpDevice -PresentOnly -Class 'AudioEndpoint' -ErrorAction SilentlyContinue)) {
        if ($d.InstanceId -and $d.FriendlyName) { $set[$d.InstanceId] = [string]$d.FriendlyName }
    }
    return $set
}

function Get-Hex {
    param($Buffer)
    if ($null -eq $Buffer -or $null -eq $script:ToArray) { return '' }
    try {
        $bytes = $script:ToArray.Invoke($null, @($Buffer))
        return (($bytes | ForEach-Object { $_.ToString('X2') }) -join '')
    } catch {
        return ''
    }
}

function Start-Ble {
    try {
        [Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher, Windows.Devices.Bluetooth.Advertisement, ContentType = WindowsRuntime] | Out-Null
        $w = New-Object Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher
        $w.ScanningMode = [Windows.Devices.Bluetooth.Advertisement.BluetoothLEScanningMode]::Active
        if (-not [BtBridge]::Subscribe($w, 'add_Received')) { throw 'не удалось подписать обработчик Received' }
        $w.Start()
        $status = [string]$w.Status
        if ($status -ne 'Started') { throw ('статус сканера: ' + $status) }

        $script:ToArray = [System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions].GetMethods() |
            Where-Object { $_.Name -eq 'ToArray' -and $_.GetParameters().Count -eq 1 } |
            Select-Object -First 1

        $script:BleWatcher = $w
        $script:BleOk = $true
        Emit @{ type = 'ble_status'; ts = (Ms); ok = $true; message = 'сканер BLE активен' }
    } catch {
        $script:BleOk = $false
        Emit @{ type = 'ble_status'; ts = (Ms); ok = $false; message = ('BLE недоступен: ' + $_.Exception.Message) }
    }
}

function Format-Mac {
    param([uint64]$Addr)
    $raw = '{0:X12}' -f $Addr
    return (($raw -split '(..)') | Where-Object { $_ } | ForEach-Object { $_ }) -join ':'
}

function Drain-Ble {
    if (-not $script:BleOk) { return }
    $limit = 300
    $i = 0
    while ($i -lt $limit) {
        $item = $null
        if (-not [BtBridge]::Events.TryDequeue([ref]$item)) { break }
        $i++
        try {
            $a = $item[1]
            if ($null -eq $a) { continue }
            $adv = $a.Advertisement
            $mac = Format-Mac -Addr ([uint64]$a.BluetoothAddress)

            $services = @()
            foreach ($s in $adv.ServiceUuids) {
                $gs = $s.ToString()
                if ($gs.Length -ge 8) { $services += $gs.Substring(4, 4).ToLower() }
            }

            $mfr = @()
            foreach ($m in $adv.ManufacturerData) {
                $cid = [int]$m.CompanyId
                $cname = $script:CompanyNames[$cid]
                if (-not $cname) { $cname = '' }
                $mfr += @{ company = $cid; companyName = $cname; hex = (Get-Hex $m.Data) }
            }

            $sec = @()
            foreach ($d in $adv.DataSections) {
                $sec += @{ type = [int]$d.DataType; hex = (Get-Hex $d.Data) }
            }

            $advType = ''
            try { $advType = [string]$a.AdvertisementType } catch { }
            $addrType = ''
            try { $addrType = [string]$a.BluetoothAddressType } catch { }
            $isScan = $false
            try { $isScan = [bool]$a.IsScanResponse } catch { }
            $isConn = $false
            try { $isConn = [bool]$a.IsConnectable } catch { }
            $isScannable = $false
            try { $isScannable = [bool]$a.IsScannable } catch { }
            $isDirected = $false
            try { $isDirected = [bool]$a.IsDirected } catch { }
            $isAnon = $false
            try { $isAnon = [bool]$a.IsAnonymous } catch { }
            $txPower = $null
            try { $txPower = [int]$a.TransmitPowerLevelInDBm } catch { }
            $advTs = [uint64]0
            try { $advTs = [uint64]$a.Timestamp } catch { }

            Emit @{
                type = 'ble'
                ts = (Ms)
                mac = $mac
                addr = ([uint64]$a.BluetoothAddress).ToString()
                name = [string]$adv.LocalName
                rssi = [int]$a.RawSignalStrengthInDBm
                advType = $advType
                addrType = $addrType
                isScanResponse = $isScan
                isConnectable = $isConn
                isScannable = $isScannable
                isDirected = $isDirected
                isAnonymous = $isAnon
                txPower = $txPower
                advTimestamp = $advTs
                services = $services
                manufacturer = $mfr
                sections = $sec
            }
        } catch {
        }
    }
}

Emit @{ type = 'hello'; ts = (Ms); pid = $PID; host = [string]$env:COMPUTERNAME }
Start-Ble
[AudioLoop]::Start() | Out-Null

$knownInfo = @{}
$initial = Get-PnpSnapshot
$prevDevices = $initial

$deviceList = @()
foreach ($d in $initial.Values) {
    $deviceList += @{ mac = $d.mac; name = $d.name; cls = $d.cls; status = $d.status; instanceId = $d.instanceId }
}
$prevAudio = Get-AudioSnapshot
Emit @{ type = 'snapshot'; ts = (Ms); devices = $deviceList; audio = @($prevAudio.Values) }
Emit @{ type = 'ready'; ts = (Ms) }

foreach ($k in $initial.Keys) {
    Emit-DeviceInfo -Device $initial[$k]
    $knownInfo[$k] = $true
}

$nextPoll = Get-Date
while ($true) {
    Drain-Ble
    Poll-Audio

    if ((Get-Date) -ge $nextPoll) {
        $nextPoll = (Get-Date).AddMilliseconds($PollMs)

        $cur = Get-PnpSnapshot

        foreach ($k in $cur.Keys) {
            if (-not $prevDevices.ContainsKey($k)) {
                $d = $cur[$k]
                Emit @{ type = 'connect'; ts = (Ms); device = @{ mac = $d.mac; name = $d.name; cls = $d.cls; status = $d.status } }
                if (-not $knownInfo.ContainsKey($k)) {
                    Emit-DeviceInfo -Device $d
                    $knownInfo[$k] = $true
                }
            }
        }

        foreach ($k in $prevDevices.Keys) {
            if (-not $cur.ContainsKey($k)) {
                $d = $prevDevices[$k]
                Emit @{ type = 'disconnect'; ts = (Ms); device = @{ mac = $d.mac; name = $d.name; cls = $d.cls; status = $d.status } }
            }
        }

        $prevDevices = $cur

        $curAudio = Get-AudioSnapshot
        foreach ($k in $curAudio.Keys) {
            if (-not $prevAudio.ContainsKey($k)) {
                Emit @{ type = 'audio'; ts = (Ms); action = 'add'; name = $curAudio[$k] }
            }
        }
        foreach ($k in $prevAudio.Keys) {
            if (-not $curAudio.ContainsKey($k)) {
                Emit @{ type = 'audio'; ts = (Ms); action = 'remove'; name = $prevAudio[$k] }
            }
        }
        $prevAudio = $curAudio
    }

    Start-Sleep -Milliseconds $BleDrainMs
}






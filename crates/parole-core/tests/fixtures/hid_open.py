import ctypes, ctypes.util
iok = ctypes.cdll.LoadLibrary(ctypes.util.find_library("IOKit"))
cf = ctypes.cdll.LoadLibrary(ctypes.util.find_library("CoreFoundation"))
iok.IOHIDManagerCreate.restype = ctypes.c_void_p
iok.IOHIDManagerCopyDevices.restype = ctypes.c_void_p
iok.IOHIDManagerCopyDevices.argtypes = [ctypes.c_void_p]
iok.IOHIDManagerSetDeviceMatching.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
iok.IOHIDDeviceOpen.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
iok.IOHIDDeviceOpen.restype = ctypes.c_int32
cf.CFSetGetCount.argtypes=[ctypes.c_void_p]; cf.CFSetGetCount.restype=ctypes.c_long
cf.CFSetGetValues.argtypes=[ctypes.c_void_p, ctypes.c_void_p]
m = iok.IOHIDManagerCreate(None, 0)
iok.IOHIDManagerSetDeviceMatching(m, None)
s = iok.IOHIDManagerCopyDevices(m)
n = cf.CFSetGetCount(s) if s else 0
arr = (ctypes.c_void_p * n)(); cf.CFSetGetValues(s, arr)
codes = {}
for d in arr:
    r = iok.IOHIDDeviceOpen(d, 0) & 0xffffffff
    codes[hex(r)] = codes.get(hex(r), 0) + 1
print(n, codes)

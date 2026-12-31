const TARGET_DLL = "QQMusicCommon.dll";
const NULL_PTR = ptr(0);

var api = null;

function getExport(dll, name) {
  var addr = Process.getModuleByName(dll).findExportByName(name);
  if (addr === null || addr === undefined) {
    throw new Error("export not found: " + dll + "!" + name);
  }
  return addr;
}

function isInvalidHandle(handle) {
  if (handle.isNull()) {
    return true;
  }
  var text = handle.toString().toLowerCase();
  return text === "0xffffffff" || text === "0xffffffffffffffff";
}

// 导出解析放在调用时才做：QQMusicCommon.dll 尚未加载时也能作为普通返回值报错，
// 而不是让脚本加载阶段抛异常。
function resolve() {
  if (api !== null) {
    return api;
  }

  api = {
    constructor: new NativeFunction(
      getExport(TARGET_DLL, "??0EncAndDesMediaFile@@QAE@XZ"),
      "pointer",
      ["pointer"],
      "thiscall"
    ),
    destructor: new NativeFunction(
      getExport(TARGET_DLL, "??1EncAndDesMediaFile@@QAE@XZ"),
      "void",
      ["pointer"],
      "thiscall"
    ),
    open: new NativeFunction(
      getExport(TARGET_DLL, "?Open@EncAndDesMediaFile@@QAE_NPB_W_N1@Z"),
      "bool",
      ["pointer", "pointer", "bool", "bool"],
      "thiscall"
    ),
    getSize: new NativeFunction(
      getExport(TARGET_DLL, "?GetSize@EncAndDesMediaFile@@QAEKXZ"),
      "uint32",
      ["pointer"],
      "thiscall"
    ),
    read: new NativeFunction(
      getExport(TARGET_DLL, "?Read@EncAndDesMediaFile@@QAEKPAEK_J@Z"),
      "uint",
      ["pointer", "pointer", "uint32", "uint64"],
      "thiscall"
    ),
    // 目标进程是 32 位，Win32 API 走 stdcall；用宽字符版本绕开 ANSI 代码页路径
    createFileW: new NativeFunction(
      getExport("kernel32.dll", "CreateFileW"),
      "pointer",
      ["pointer", "uint32", "uint32", "pointer", "uint32", "uint32", "pointer"],
      "stdcall"
    ),
    writeFile: new NativeFunction(
      getExport("kernel32.dll", "WriteFile"),
      "int",
      ["pointer", "pointer", "uint32", "pointer", "pointer"],
      "stdcall"
    ),
    closeHandle: new NativeFunction(
      getExport("kernel32.dll", "CloseHandle"),
      "int",
      ["pointer"],
      "stdcall"
    ),
    deleteFileW: new NativeFunction(
      getExport("kernel32.dll", "DeleteFileW"),
      "int",
      ["pointer"],
      "stdcall"
    ),
  };
  return api;
}

rpc.exports = {
  init: function () {
    try {
      resolve();
      return { ok: true };
    } catch (e) {
      return { ok: false, error: String(e) };
    }
  },

  // 永不抛异常：RPC 错误响应会让 frida-rust 解析失败并永久阻塞
  decrypt: function (srcFileName, tmpFileName) {
    var tmpPath = null;
    try {
      var a = resolve();
      var buffer = null;
      var fileSize = 0;

      var object = Memory.alloc(0x28);
      a.constructor(object);
      try {
        var srcPath = Memory.allocUtf16String(srcFileName);
        if (!a.open(object, srcPath, 1, 0)) {
          throw new Error("Open 失败: " + srcFileName);
        }

        fileSize = a.getSize(object);
        if (fileSize === 0) {
          throw new Error("GetSize 返回 0: " + srcFileName);
        }

        buffer = Memory.alloc(fileSize);
        var readBytes = a.read(object, buffer, fileSize, 0);
        if (readBytes !== fileSize) {
          throw new Error(
            "Read 字节数不符: 期望 " + fileSize + " 实际 " + readBytes
          );
        }
      } finally {
        a.destructor(object);
      }

      tmpPath = Memory.allocUtf16String(tmpFileName);
      var handle = a.createFileW(
        tmpPath,
        0x40000000, // GENERIC_WRITE
        1, // FILE_SHARE_READ
        NULL_PTR,
        2, // CREATE_ALWAYS
        0x80, // FILE_ATTRIBUTE_NORMAL
        NULL_PTR
      );
      if (isInvalidHandle(handle)) {
        throw new Error("CreateFileW 失败: " + tmpFileName);
      }

      var written = Memory.alloc(4);
      var writeOk = a.writeFile(handle, buffer, fileSize, written, NULL_PTR);
      a.closeHandle(handle);
      if (!writeOk || written.readU32() !== fileSize) {
        throw new Error("WriteFile 失败: " + tmpFileName);
      }

      return { ok: true, size: fileSize };
    } catch (e) {
      if (tmpPath !== null) {
        try {
          resolve().deleteFileW(tmpPath);
        } catch (ignore) {}
      }
      return { ok: false, error: String(e) };
    }
  },
};

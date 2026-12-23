// 宿主桥接的类型声明：这里只有类型，运行时实现在宿主里。
// 声明文件不会执行任何代码，也不需要按“可执行代码”审查。

declare const moduleName: string;

export interface HostBridge {
  globalShortcut: {
    register(accelerator: string): void;
    unregister(accelerator: string): void;
  };
  exec(command: string): Promise<string>;
}

export type LazyModule = typeof import(moduleName);

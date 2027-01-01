package com.tyxy.pchm00kit;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

public class MainActivity extends Activity {

    static {
        System.loadLibrary("pchm00kit");
    }

    private native String nativeProbe();

    private native String nativeScan();

    private native String nativeMatrix();

    private native String nativeBinder();

    private native String nativeKgsl();

    private native String nativeTrigger(int rounds, int pump, int conn);

    private native String nativeExploit(int sec, int threads, int dlen, Object cb);

    private native String nativeAudit();

    private native String nativeTry(int sec, Object cb);

    private native String nativeEnvLine();

    private native void nativeStop();

    private native int nativeBusy();

    private native void nativeForceReset();

    private TextView logView;
    private TextView envView;
    private TextView statusView;
    private ScrollView scroll;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;
    private volatile boolean busy = false;
    private volatile boolean stopped = false;
    private long runStart = 0;
    private String runBase = "";
    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            if (!busy) return;
            long sec = (System.currentTimeMillis() - runStart) / 1000;
            statusView.setText(runBase + " · 已用 " + sec + " 秒");
            ui.postDelayed(this, 200);
        }
    };
    private final int[] actionIds = {
        R.id.btn_all, R.id.btn_try, R.id.btn_audit, R.id.btn_probe, R.id.btn_scan,
        R.id.btn_matrix, R.id.btn_binder, R.id.btn_kgsl, R.id.btn_trigger, R.id.btn_exploit
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        logView = (TextView) findViewById(R.id.log);
        envView = (TextView) findViewById(R.id.env_line);
        statusView = (TextView) findViewById(R.id.status_line);
        scroll = (ScrollView) findViewById(R.id.log_panel);
        prefs = getSharedPreferences("run", MODE_PRIVATE);
        if (prefs.getBoolean("running", false)) {
            append("上次运行异常终止：进程在内核交互过程中被终止\n");
            prefs.edit().putBoolean("running", false).apply();
        }
        View legacy = findViewById(R.id.btn_exploit);
        if (legacy != null) legacy.setVisibility(View.GONE);
        findViewById(R.id.btn_audit).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runAudit();
            }
        });
        findViewById(R.id.btn_try).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runTry();
            }
        });
        findViewById(R.id.btn_all).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runAll();
            }
        });
        bind(R.id.btn_probe, 0);
        bind(R.id.btn_scan, 1);
        bind(R.id.btn_matrix, 2);
        bind(R.id.btn_binder, 3);
        bind(R.id.btn_kgsl, 4);
        findViewById(R.id.btn_trigger).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runTrigger();
            }
        });
        findViewById(R.id.btn_export).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                exportLog();
            }
        });
        findViewById(R.id.btn_stop).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                stopAll();
            }
        });
        findViewById(R.id.btn_copy).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyAll();
            }
        });
        findViewById(R.id.btn_clear).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                logView.setText("");
            }
        });
        if (checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.WRITE_EXTERNAL_STORAGE, Manifest.permission.READ_EXTERNAL_STORAGE}, 1);
        }
        try {
            append("Kitsune v" + getPackageManager().getPackageInfo(getPackageName(), 0).versionName + " 已就绪\n");
        } catch (Exception e) {
        }
        setButtons(true);
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String line = nativeEnvLine();
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        envView.setText(line);
                    }
                });
            }
        }, "env").start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final int n = nativeBusy();
                if (n != 0) {
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            busy = true;
                            statusView.setText("状态：任务仍在跑（原生层未释放），点停止可中断");
                            setButtons(false);
                        }
                    });
                }
            }
        }, "sync").start();
    }

    public void onLog(String s) {
        final String t = s;
        ui.post(new Runnable() {
            @Override
            public void run() {
                append(t);
            }
        });
    }

    private void append(String s) {
        logView.append(s);
        scroll.post(new Runnable() {
            @Override
            public void run() {
                scroll.fullScroll(View.FOCUS_DOWN);
            }
        });
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }

    private void setButtons(boolean enabled) {
        for (int i = 0; i < actionIds.length; i++) {
            View v = findViewById(actionIds[i]);
            if (v != null) v.setEnabled(enabled);
        }
        View stop = findViewById(R.id.btn_stop);
        if (stop != null) stop.setEnabled(true);
    }

    private boolean enter(String status) {
        if (busy) {
            toast("当前任务还在跑，点「停止」强制中断后再试");
            return false;
        }
        busy = true;
        stopped = false;
        runBase = status;
        runStart = System.currentTimeMillis();
        ui.removeCallbacks(ticker);
        statusView.setText(runBase + " · 已用 0 秒");
        ui.postDelayed(ticker, 200);
        setButtons(false);
        logView.setText("");
        return true;
    }

    private void leave(final String note) {
        busy = false;
        ui.removeCallbacks(ticker);
        ui.post(new Runnable() {
            @Override
            public void run() {
                setButtons(true);
                statusView.setText(note);
            }
        });
    }

    private void waitNativeIdle(int ms) {
        long t0 = System.currentTimeMillis();
        while (nativeBusy() != 0 && System.currentTimeMillis() - t0 < ms) {
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
            }
        }
    }

    private void stopAll() {
        nativeStop();
        waitNativeIdle(1500);
        if (nativeBusy() != 0) {
            nativeForceReset();
            waitNativeIdle(400);
        }
        busy = false;
        ui.removeCallbacks(ticker);
        stopped = true;
        prefs.edit().putBoolean("running", false).apply();
        setButtons(true);
        statusView.setText(nativeBusy() != 0 ? "状态：已强制复位，可以继续点按钮" : "状态：已停止，原生子进程已被回收");
        append("\n--- 已按停止，子进程已杀 ---\n");
        toast("已中断");
    }

    private void exportLog() {
        CharSequence text = logView.getText();
        if (text == null || text.length() == 0) {
            toast("没有可导出的内容");
            return;
        }
        if (checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.WRITE_EXTERNAL_STORAGE}, 1);
            Toast.makeText(this, R.string.perm_denied, Toast.LENGTH_LONG).show();
            return;
        }
        try {
            File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
            if (!dir.exists()) {
                dir.mkdirs();
            }
            String ts = new SimpleDateFormat("MMdd-HHmmss", Locale.US).format(new Date());
            File f = new File(dir, "kitsune-" + ts + ".txt");
            FileOutputStream fo = new FileOutputStream(f);
            fo.write(text.toString().getBytes("UTF-8"));
            fo.flush();
            fo.close();
            Toast.makeText(this, "已导出 " + f.getAbsolutePath(), Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, "导出失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void copyAll() {
        CharSequence text = logView.getText();
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm == null || text == null || text.length() == 0) {
            toast("没有可复制的内容");
            return;
        }
        cm.setPrimaryClip(ClipData.newPlainText("kitsune", text));
        Toast.makeText(this, "已复制 " + text.length() + " 字符", Toast.LENGTH_SHORT).show();
    }

    private void bind(int id, final int which) {
        findViewById(id).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runSection(which);
            }
        });
    }

    private String section(int which) {
        waitNativeIdle(4000);
        switch (which) {
            case 0:
                return nativeProbe();
            case 1:
                return nativeScan();
            case 2:
                return nativeMatrix();
            case 3:
                return nativeBinder();
            case 4:
                return nativeKgsl();
            default:
                return "";
        }
    }

    private int readInt(int id, int def) {
        EditText e = (EditText) findViewById(id);
        try {
            return Integer.parseInt(e.getText().toString().trim());
        } catch (Exception ignored) {
            return def;
        }
    }

    private void runSection(final int which) {
        final String[] names = { "环境", "设备节点", "路径矩阵", "binder", "kgsl" };
        if (!enter("状态：正在跑「" + names[which] + "」，点停止可中断")) return;
        new Thread(new Runnable() {
            @Override
            public void run() {
                String s = "";
                try {
                    s = section(which);
                } catch (Throwable t) {
                    s = "异常：" + t + "\n";
                }
                final String out = s;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append(out);
                    }
                });
                leave("状态：空闲，可以点下一个");
            }
        }, "probe").start();
    }

    private void runAudit() {
        if (!enter("状态：正在跑诊断（十面 + binder 事务面），点停止可中断")) return;
        new Thread(new Runnable() {
            @Override
            public void run() {
                String s = "";
                try {
                    s = nativeAudit();
                } catch (Throwable t) {
                    s = "异常：" + t + "\n";
                }
                final String out = s;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append(out);
                    }
                });
                leave("状态：诊断结束，可以导出");
            }
        }, "audit").start();
    }

    private void runTry() {
        if (!enter("状态：正在跑十三条链，点停止可中断")) return;
        final int sec = readInt(R.id.in_sec, 60);
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    waitNativeIdle(4000);
                    nativeTry(sec, MainActivity.this);
                } catch (Throwable t) {
                    final String e = "异常：" + t + "\n";
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            append(e);
                        }
                    });
                }
                leave("状态：尝试结束");
            }
        }, "try").start();
    }

    private void runAll() {
        if (!enter("状态：一键全跑中（先诊断，再十三条链），点停止可中断")) return;
        prefs.edit().putBoolean("running", true).apply();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    waitNativeIdle(4000);
                    final String a = nativeAudit();
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            append(a);
                        }
                    });
                    if (stopped) return;
                    waitNativeIdle(4000);
                    if (stopped) return;
                    nativeTry(260, MainActivity.this);
                } catch (Throwable t) {
                    final String e = "异常：" + t + "\n";
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            append(e);
                        }
                    });
                } finally {
                    prefs.edit().putBoolean("running", false).apply();
                    busy = false;
                    final boolean wasStopped = stopped;
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            setButtons(true);
                            if (wasStopped) {
                                statusView.setText("状态：已停止");
                                return;
                            }
                            statusView.setText("状态：全部结束，已自动导出");
                            append("\n--- 全部结束，正在导出 ---\n");
                            exportLog();
                        }
                    });
                }
            }
        }, "allrun").start();
    }

    private void runTrigger() {
        if (!enter("状态：正在跑 trigger，点停止可中断")) return;
        final int rounds = readInt(R.id.in_rounds, 20000);
        final int pump = readInt(R.id.in_threads, 2);
        final int conn = readInt(R.id.in_conn, 2);
        new Thread(new Runnable() {
            @Override
            public void run() {
                String s = "";
                try {
                    s = nativeTrigger(rounds, pump, conn);
                } catch (Throwable t) {
                    s = "异常：" + t + "\n";
                }
                final String out = s;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append(out);
                    }
                });
                leave("状态：trigger 结束");
            }
        }, "trigger").start();
    }
}

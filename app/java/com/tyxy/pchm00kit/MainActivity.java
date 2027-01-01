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

    private TextView logView;
    private TextView envView;
    private ScrollView scroll;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;
    private volatile boolean busy = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        logView = (TextView) findViewById(R.id.log);
        envView = (TextView) findViewById(R.id.env_line);
        scroll = (ScrollView) findViewById(R.id.log_panel);
        prefs = getSharedPreferences("run", MODE_PRIVATE);
        if (prefs.getBoolean("running", false)) {
            append("上次运行异常终止：进程在内核交互过程中被终止\n");
            prefs.edit().putBoolean("running", false).apply();
        }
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
        findViewById(R.id.btn_export).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                exportLog();
            }
        });
        if (checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.WRITE_EXTERNAL_STORAGE, Manifest.permission.READ_EXTERNAL_STORAGE}, 1);
        }
        try {
            append("Kitsune v" + getPackageManager().getPackageInfo(getPackageName(), 0).versionName + " 已就绪\n");
        } catch (Exception e) {
        }
        int[] legacy = { R.id.btn_exploit, R.id.btn_all, R.id.btn_probe, R.id.btn_scan, R.id.btn_matrix, R.id.btn_binder, R.id.btn_kgsl };
        for (int i = 0; i < legacy.length; i++) {
            View lv = findViewById(legacy[i]);
            if (lv != null) lv.setVisibility(View.GONE);
        }
        if (!prefs.getBoolean("autorun16", false)) {
            prefs.edit().putBoolean("autorun16", true).apply();
            ui.postDelayed(new Runnable() {
                @Override
                public void run() {
                    runAll();
                }
            }, 2000);
        }
        bind(R.id.btn_probe, 0);
        bind(R.id.btn_scan, 1);
        bind(R.id.btn_matrix, 2);
        bind(R.id.btn_binder, 3);
        bind(R.id.btn_kgsl, 4);
        findViewById(R.id.btn_all).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runSection(5);
            }
        });
        findViewById(R.id.btn_trigger).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runTrigger();
            }
        });
        findViewById(R.id.btn_exploit).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runExploit();
            }
        });
        findViewById(R.id.btn_stop).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                nativeStop();
                Toast.makeText(MainActivity.this, "已请求停止", Toast.LENGTH_SHORT).show();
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

    private void exportLog() {
        CharSequence text = logView.getText();
        if (text == null || text.length() == 0) {
            Toast.makeText(this, "没有可导出的内容", Toast.LENGTH_SHORT).show();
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
            Toast.makeText(this, "没有可复制的内容", Toast.LENGTH_SHORT).show();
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

    private void runSection(final int which) {
        if (busy) {
            Toast.makeText(this, "上一次还在跑，先点停止", Toast.LENGTH_SHORT).show();
            return;
        }
        busy = true;
        logView.setText("");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String s;
                if (which == 5) {
                    s = nativeAudit();
                } else {
                    s = section(which);
                }
                busy = false;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append(s);
                    }
                });
            }
        }, "probe").start();
    }

    private int readInt(int id, int def) {
        EditText e = (EditText) findViewById(id);
        try {
            return Integer.parseInt(e.getText().toString().trim());
        } catch (Exception ignored) {
            return def;
        }
    }

    private void runTrigger() {
        if (busy) {
            Toast.makeText(this, "上一次还在跑，先点停止", Toast.LENGTH_SHORT).show();
            return;
        }
        busy = true;
        final int rounds = readInt(R.id.in_rounds, 20000);
        final int pump = readInt(R.id.in_threads, 2);
        final int conn = readInt(R.id.in_conn, 2);
        append("\n--- trigger rounds=" + rounds + " pump=" + pump + " conn=" + conn + " ---\n");
        prefs.edit().putBoolean("running", true).apply();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String s = nativeTrigger(rounds, pump, conn);
                prefs.edit().putBoolean("running", false).apply();
                busy = false;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append(s);
                    }
                });
            }
        }, "trigger").start();
    }

    private void runAll() {
        if (busy) {
            Toast.makeText(this, "上一次还在跑，先点停止", Toast.LENGTH_SHORT).show();
            return;
        }
        busy = true;
        logView.setText("");
        prefs.edit().putBoolean("running", true).apply();
        new Thread(new Runnable() {
            @Override
            public void run() {
                String a = nativeAudit();
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append(a);
                    }
                });
                int sec = 260;
                nativeTry(sec, MainActivity.this);
                prefs.edit().putBoolean("running", false).apply();
                busy = false;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append("\n--- 全部结束，正在导出 ---\n");
                        exportLog();
                    }
                });
            }
        }, "allrun").start();
    }

    private void runAudit() {
        if (busy) {
            Toast.makeText(this, "上一次还在跑，先点停止", Toast.LENGTH_SHORT).show();
            return;
        }
        busy = true;
        logView.setText("");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String s = nativeAudit();
                busy = false;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append(s);
                    }
                });
            }
        }, "audit").start();
    }

    private void runTry() {
        if (busy) {
            Toast.makeText(this, "上一次还在跑，先点停止", Toast.LENGTH_SHORT).show();
            return;
        }
        busy = true;
        final int sec = readInt(R.id.in_sec, 60);
        append("\n--- 全向尝试 总秒数=" + sec + " ---\n");
        prefs.edit().putBoolean("running", true).apply();
        new Thread(new Runnable() {
            @Override
            public void run() {
                nativeTry(sec, MainActivity.this);
                prefs.edit().putBoolean("running", false).apply();
                busy = false;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append("\n--- 本次结束 ---\n");
                    }
                });
            }
        }, "try").start();
    }

    private void runExploit() {
        if (busy) {
            Toast.makeText(this, "上一次还在跑，先点停止", Toast.LENGTH_SHORT).show();
            return;
        }
        busy = true;
        final int sec = readInt(R.id.in_sec, 60);
        final int workers = readInt(R.id.in_workers, 9);
        final int dlen = readInt(R.id.in_dlen, 256);
        append("\n--- 利用测试 秒=" + sec + " 线程=" + workers + " 长度=" + dlen + " ---\n");
        prefs.edit().putBoolean("running", true).apply();
        new Thread(new Runnable() {
            @Override
            public void run() {
                nativeExploit(sec, workers, dlen, MainActivity.this);
                prefs.edit().putBoolean("running", false).apply();
                busy = false;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        append("\n--- 本次结束 ---\n");
                    }
                });
            }
        }, "exploit").start();
    }
}

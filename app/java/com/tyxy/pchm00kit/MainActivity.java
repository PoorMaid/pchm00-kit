package com.tyxy.pchm00kit;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

public class MainActivity extends Activity {

    static {
        System.loadLibrary("pchm00kit");
    }

    private native String nativeProbe();

    private native String nativeTrigger(int rounds, int pump, int conn);

    private TextView logView;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        logView = (TextView) findViewById(R.id.log);
        prefs = getSharedPreferences("run", MODE_PRIVATE);
        if (prefs.getBoolean("running", false)) {
            logView.append("上次运行异常终止：进程在触发过程中被终止（可能是命中内核 UAF）\n");
            prefs.edit().putBoolean("running", false).apply();
        }
        findViewById(R.id.btn_probe).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runProbe();
            }
        });
        findViewById(R.id.btn_trigger).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runTrigger();
            }
        });
    }

    private void runProbe() {
        logView.setText("");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String s = nativeProbe();
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        logView.append(s);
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
        final int rounds = readInt(R.id.in_rounds, 20000);
        final int pump = readInt(R.id.in_threads, 2);
        final int conn = readInt(R.id.in_conn, 2);
        logView.append("\n--- trigger rounds=" + rounds + " pump=" + pump + " conn=" + conn + " ---\n");
        prefs.edit().putBoolean("running", true).apply();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String s = nativeTrigger(rounds, pump, conn);
                prefs.edit().putBoolean("running", false).apply();
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        logView.append(s);
                    }
                });
            }
        }, "trigger").start();
    }
}

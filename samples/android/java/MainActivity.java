package dev.unityrecomp.mobile.probe;

import android.app.Activity;
import android.opengl.GLES20;
import android.opengl.GLSurfaceView;
import android.opengl.Matrix;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.widget.FrameLayout;
import android.widget.TextView;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.FloatBuffer;
import javax.microedition.khronos.egl.EGLConfig;
import javax.microedition.khronos.opengles.GL10;

public final class MainActivity extends Activity {
    static { System.loadLibrary("urmprobe"); }
    private static native int validate();
    private GLSurfaceView view;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        int result = validate();
        view = new GLSurfaceView(this);
        view.setEGLContextClientVersion(3);
        view.getHolder().setFixedSize(960, 540);
        view.setRenderer(new Cube());
        FrameLayout root = new FrameLayout(this);
        root.addView(view);
        TextView status = new TextView(this);
        status.setText(result >= 0 ? "ARM64  |  " + result + " vetores coincidem" :
                "Falha no vetor " + (-1 - result));
        status.setTextColor(0xffffffff);
        status.setPadding(22, 16, 22, 16);
        root.addView(status, new FrameLayout.LayoutParams(-2, -2, Gravity.TOP | Gravity.LEFT));
        setContentView(root);
    }

    @Override protected void onPause() { view.onPause(); super.onPause(); }
    @Override protected void onResume() { super.onResume(); view.onResume(); }

    static final class Cube implements GLSurfaceView.Renderer {
        private static final float[] V = {
            -1,-1,-1, 1,-1,-1, 1,1,-1, -1,1,-1, -1,-1,1, 1,-1,1, 1,1,1, -1,1,1
        };
        private static final byte[] INDEX = {
            0,2,1,0,3,2,4,5,6,4,6,7,0,4,7,0,7,3,
            1,2,6,1,6,5,0,1,5,0,5,4,3,7,6,3,6,2
        };
        private final float[] projection = new float[16], model = new float[16], mvp = new float[16];
        private FloatBuffer vertices;
        private ByteBuffer indices;
        private int program, position, matrix;
        private long start, last;

        private static int shader(int kind, String source) {
            int id = GLES20.glCreateShader(kind);
            GLES20.glShaderSource(id, source);
            GLES20.glCompileShader(id);
            int[] ok = new int[1];
            GLES20.glGetShaderiv(id, GLES20.GL_COMPILE_STATUS, ok, 0);
            if (ok[0] == 0) throw new IllegalStateException(GLES20.glGetShaderInfoLog(id));
            return id;
        }

        @Override public void onSurfaceCreated(GL10 gl, EGLConfig config) {
            GLES20.glClearColor(.045f,.09f,.16f,1f);
            GLES20.glEnable(GLES20.GL_DEPTH_TEST);
            int vs = shader(GLES20.GL_VERTEX_SHADER, "attribute vec3 p;uniform mat4 m;varying vec3 c;"
                    + "void main(){c=vec3(0.3,0.66,0.86)+p*0.16;gl_Position=m*vec4(p,1.0);}");
            int fs = shader(GLES20.GL_FRAGMENT_SHADER, "precision mediump float;varying vec3 c;"
                    + "void main(){gl_FragColor=vec4(c,1.0);}");
            program = GLES20.glCreateProgram();
            GLES20.glAttachShader(program,vs);
            GLES20.glAttachShader(program,fs);
            GLES20.glLinkProgram(program);
            int[] ok = new int[1];
            GLES20.glGetProgramiv(program,GLES20.GL_LINK_STATUS,ok,0);
            if (ok[0] == 0) throw new IllegalStateException(GLES20.glGetProgramInfoLog(program));
            position = GLES20.glGetAttribLocation(program,"p");
            matrix = GLES20.glGetUniformLocation(program,"m");
            vertices = ByteBuffer.allocateDirect(4 * V.length).order(ByteOrder.nativeOrder()).asFloatBuffer();
            vertices.put(V).position(0);
            indices = ByteBuffer.allocateDirect(INDEX.length);
            indices.put(INDEX).position(0);
            start = System.nanoTime();
            Log.i("URMProbe","renderer=" + GLES20.glGetString(GLES20.GL_RENDERER)
                    + " version=" + GLES20.glGetString(GLES20.GL_VERSION));
        }

        @Override public void onSurfaceChanged(GL10 gl,int width,int height) {
            GLES20.glViewport(0,0,width,height);
            Matrix.perspectiveM(projection,0,50f,(float)width/Math.max(1,height),.1f,20f);
            Log.i("URMProbe","surface=" + width + "x" + height);
        }

        @Override public void onDrawFrame(GL10 gl) {
            long remaining = 33333333L - (System.nanoTime() - last);
            if (remaining > 0) {
                try { Thread.sleep(remaining / 1000000L, (int)(remaining % 1000000L)); }
                catch (InterruptedException interruption) { Thread.currentThread().interrupt(); }
            }
            last = System.nanoTime();
            float angle = ((last - start) / 1000000000f) * 38f;
            Matrix.setIdentityM(model,0);
            Matrix.translateM(model,0,0,0,-6f);
            Matrix.rotateM(model,0,angle,1f,1f,.25f);
            Matrix.multiplyMM(mvp,0,projection,0,model,0);
            GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT | GLES20.GL_DEPTH_BUFFER_BIT);
            GLES20.glUseProgram(program);
            GLES20.glUniformMatrix4fv(matrix,1,false,mvp,0);
            GLES20.glEnableVertexAttribArray(position);
            GLES20.glVertexAttribPointer(position,3,GLES20.GL_FLOAT,false,0,vertices);
            GLES20.glDrawElements(GLES20.GL_TRIANGLES,INDEX.length,GLES20.GL_UNSIGNED_BYTE,indices);
        }
    }
}

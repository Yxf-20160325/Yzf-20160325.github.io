/* mp-relay-web.js —— 网页端 <-> 微信小游戏 联机互通桥
 * 以独立脚本方式加载，纯增量、不改动原有 PeerJS 逻辑。
 * 通过 notificationSocket 的 mp2-* 事件与服务端 relay 通信，
 * 让网页玩家与小游戏玩家在同一房间互相可见、同场竞速。
 * 任何异常都被吞掉，绝不影响原网页游戏。
 */
(function () {
  'use strict';

  var joinedRoom = null;      // 已通过 relay 加入的房间号
  var joinedPid = null;       // relay 分配的玩家 id
  var lastPos = null;         // 上一次自己坐标 {x,y}
  var listenersReady = false;
  var pollTimer = null;

  function safe(fn) { try { return fn(); } catch (e) { return null; } }

  function mp() {
    try { return (typeof gameState !== 'undefined' && gameState && gameState.multiplayer) || null; }
    catch (e) { return null; }
  }
  function socket() {
    try { return (typeof notificationSocket !== 'undefined' && notificationSocket) || null; }
    catch (e) { return null; }
  }
  function emit(ev, data, cb) {
    safe(function () {
      var s = socket();
      if (!s || !s.connected) return;
      if (typeof cb === 'function') s.emit('mp2-' + ev, data, cb);
      else s.emit('mp2-' + ev, data);
    });
  }

  // 自己玩家对象
  function me() {
    var m = mp();
    if (!m || !m.currentPlayerId || !m.players) return null;
    return m.players[m.currentPlayerId] || null;
  }

  // ===== 接收：注册 socket 监听（socket 建立后只注册一次）=====
  function registerListeners() {
    if (listenersReady) return;
    var s = socket();
    if (!s || typeof s.on !== 'function') return;
    listenersReady = true;

    s.on('mp2-room-state', function (d) {
      safe(function () {
        if (!d || (joinedRoom && d.roomId !== joinedRoom)) return;
        var m = mp(); if (!m) return;
        if (!m.players) m.players = {};
        (d.players || []).forEach(function (p) {
          if (!p || !p.id || p.id === joinedPid) return;
          m.players[p.id] = {
            id: p.id, name: p.name, color: p.color,
            x: p.x == null ? 1 : p.x, y: p.y == null ? 1 : p.y,
            isHost: !!p.isHost, reachedExit: !!p.reachedExit, isRelay: true
          };
        });
        // 若本地迷宫为空，采用房间共享的迷宫（小游戏房主生成，图例与网页一致）
        if (d.maze && d.maze.length && (!m.maze || !m.maze.length)) {
          m.maze = d.maze;
          m.start = d.start || { x: 1, y: 1 };
          m.exit = d.exit || { x: d.maze[0].length - 1, y: d.maze.length - 2 };
          m.teleporters = d.teleporters || [];
          safe(function () { if (typeof startMultiplayerGame === 'function') startMultiplayerGame(); });
        }
        safe(function () { if (typeof drawMultiplayerMaze === 'function') drawMultiplayerMaze(); });
        safe(function () { if (typeof updatePlayerList === 'function') updatePlayerList(); });
      });
    });

    s.on('mp2-player-joined', function (d) {
      safe(function () {
        if (!d || (joinedRoom && d.roomId !== joinedRoom)) return;
        var m = mp(); if (!m) return;
        var p = d.player; if (!p || !p.id) return;
        if (!m.players) m.players = {};
        if (!m.players[p.id]) {
          m.players[p.id] = {
            id: p.id, name: p.name, color: p.color,
            x: p.x == null ? 1 : p.x, y: p.y == null ? 1 : p.y,
            isHost: !!p.isHost, isRelay: true
          };
          safe(function () { if (typeof drawMultiplayerMaze === 'function') drawMultiplayerMaze(); });
          safe(function () { if (typeof updatePlayerList === 'function') updatePlayerList(); });
        }
      });
    });

    s.on('mp2-player-move', function (d) {
      safe(function () {
        if (!d || (joinedRoom && d.roomId !== joinedRoom)) return;
        var m = mp(); if (!m || !m.players) return;
        var p = m.players[d.playerId];
        if (p) {
          p.x = d.x; p.y = d.y;
          safe(function () { if (typeof drawMultiplayerMaze === 'function') drawMultiplayerMaze(); });
        }
      });
    });

    s.on('mp2-player-left', function (d) {
      safe(function () {
        if (!d || (joinedRoom && d.roomId !== joinedRoom)) return;
        var m = mp(); if (!m || !m.players) return;
        // 服务器会把 player-left 广播给所有人（含离开者自己），不要删掉本地自己
        if (d.playerId === joinedPid || (m.currentPlayerId && d.playerId === m.currentPlayerId)) return;
        delete m.players[d.playerId];
        safe(function () { if (typeof drawMultiplayerMaze === 'function') drawMultiplayerMaze(); });
        safe(function () { if (typeof updatePlayerList === 'function') updatePlayerList(); });
      });
    });

    s.on('mp2-maze-updated', function (d) {
      safe(function () {
        if (!d || (joinedRoom && d.roomId !== joinedRoom)) return;
        var m = mp(); if (!m) return;
        // 房主自己不覆盖本地迷宫
        if (m.isHost && m.maze && m.maze.length) return;
        if (d.maze) {
          m.maze = d.maze; m.start = d.start; m.exit = d.exit;
          m.teleporters = d.teleporters || [];
          safe(function () { if (typeof drawMultiplayerMaze === 'function') drawMultiplayerMaze(); });
        }
      });
    });

    s.on('mp2-reached-exit', function (d) {
      safe(function () {
        if (!d || (joinedRoom && d.roomId !== joinedRoom)) return;
        var m = mp(); if (!m || !m.players) return;
        var p = m.players[d.playerId];
        if (p) {
          p.reachedExit = true;
          safe(function () {
            if (typeof showMessageToSelf === 'function' && d.playerId !== joinedPid) {
              showMessageToSelf((p.name || '玩家') + ' 到达了终点！');
            }
          });
          safe(function () { if (typeof drawMultiplayerMaze === 'function') drawMultiplayerMaze(); });
        }
      });
    });

    s.on('mp2-chat', function (d) {
      safe(function () {
        if (!d || (joinedRoom && d.roomId !== joinedRoom)) return;
        safe(function () {
          if (typeof addChatMessage === 'function') addChatMessage(d.sender, d.text, d.color, null, d.messageId);
          else if (typeof showMessageToSelf === 'function') showMessageToSelf(d.sender + ': ' + d.text);
        });
      });
    });
  }

  // ===== 加入检测：进入多人房间后自动 mp2-join =====
  function pollJoinAndMove() {
    safe(function () {
      var m = mp(); if (!m) return;
      registerListeners();
      var s = socket(); if (!s || !s.connected) return;
      var pid = m.currentPlayerId;
      var room = m.roomCode || ((typeof gameState !== 'undefined' && gameState && gameState.roomId) || null);
      if (!pid || !room) { joinedRoom = null; lastPos = null; return; }

      if (joinedRoom !== room) {
        joinedRoom = room;
        lastPos = null;
        var me0 = m.players[pid] || {};
        emit('join', {
          roomId: room,
          player: {
            id: pid,
            clientId: (typeof gameState !== 'undefined' && gameState && gameState.clientId) || pid,
            name: (typeof gameState !== 'undefined' && gameState && gameState.playerName) || '网页玩家',
            color: me0.color || '#45B7D1',
            isHost: !!m.isHost,
            x: me0.x == null ? 1 : me0.x,
            y: me0.y == null ? 1 : me0.y
          }
        }, function (res) { safe(function () { if (res && res.playerId) joinedPid = res.playerId; }); });
        // 房主共享迷宫（图例 0/1/2/3 与两端一致）
        if (m.isHost && m.maze && m.maze.length) {
          emit('maze', {
            roomId: room, maze: m.maze,
            start: m.start || { x: 1, y: 1 },
            exit: m.exit || { x: m.maze[0].length - 1, y: m.maze.length - 2 },
            teleporters: m.teleporters || []
          });
        }
      }

      // 位置变化 -> mp2-move（含传送后的大幅位移）
      var me1 = m.players[pid];
      if (me1 && me1.x != null && me1.y != null) {
        if (!lastPos || lastPos.x !== me1.x || lastPos.y !== me1.y) {
          lastPos = { x: me1.x, y: me1.y };
          emit('move', { roomId: room, x: me1.x, y: me1.y });
        }
      }
    });
  }

  // ===== 聊天发送：包裹原 sendChatMessage =====
  safe(function () {
    var orig = window.sendChatMessage;
    if (typeof orig === 'function') {
      window.sendChatMessage = function () {
        var args = arguments;
        // 必须在调用原函数之前读取：原函数发送后会清空输入框
        var inp = document.getElementById('chatInput');
        var inp2 = document.getElementById('chatInputModal');
        var text = (inp && inp.value.trim()) || (inp2 && inp2.value.trim()) || (args && args[0]) || '';
        var r = orig.apply(this, args);
        safe(function () {
          if (!joinedRoom || !text) return;
          emit('chat', {
            roomId: joinedRoom, text: text,
            messageId: 'w_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6)
          });
        });
        return r;
      };
    }
  });

  // 到达终点检测：轮询 reachedExit
  var exitTimer = setInterval(function () {
    safe(function () {
      if (!joinedRoom) return;
      var me2 = me();
      if (me2 && me2.reachedExit && !me2._mp2ExitSent) {
        me2._mp2ExitSent = true;
        emit('exit', { roomId: joinedRoom });
      }
    });
  }, 500);

  pollTimer = setInterval(pollJoinAndMove, 200);
  // 页面卸载时离开
  safe(function () {
    window.addEventListener('beforeunload', function () {
      if (joinedRoom) emit('leave', { roomId: joinedRoom });
    });
  });

  window.__mpRelayWeb = { get joinedRoom() { return joinedRoom; }, get joinedPid() { return joinedPid; } };
})();

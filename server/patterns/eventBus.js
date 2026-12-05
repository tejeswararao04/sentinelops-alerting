export class EventBus {
  constructor() {
    this.handlers = new Map();
    this.published = 0;
  }

  on(event, handler) {
    if (typeof handler !== 'function') throw new TypeError('handler must be a function');
    const handlers = this.handlers.get(event) || new Set();
    handlers.add(handler);
    this.handlers.set(event, handlers);
    return () => handlers.delete(handler);
  }

  once(event, handler) {
    const unsubscribe = this.on(event, async (payload, name) => {
      unsubscribe();
      await handler(payload, name);
    });
    return unsubscribe;
  }

  async publish(event, payload = {}) {
    this.published += 1;
    const handlers = [...(this.handlers.get(event) || []), ...(this.handlers.get('*') || [])];
    await Promise.allSettled(handlers.map((handler) => this.#run(handler, event, payload)));
  }

  async #run(handler, event, payload) {
    try {
      await handler(payload, event);
    } catch (error) {
      console.error(`[eventBus] handler failed for ${event}:`, error?.message || error);
    }
  }
}

from flask import Flask, request, jsonify, render_template, session, redirect, url_for
from flask_cors import CORS
import mysql.connector
from mysql.connector import Error
import bcrypt
from datetime import date, datetime
from functools import wraps
import os
import re

app = Flask(__name__, static_folder='static', template_folder='templates')
app.secret_key = 'bdf_market_secret_key_2026_cambiar_en_produccion'
CORS(app, supports_credentials=True, origins=['http://localhost:5000', 'http://127.0.0.1:5000'])

DB_CONFIG = {
    'host': 'localhost',
    'database': 'inventario',
    'user': 'root',
    'password': 'navertin8',  
    'port': 3306
}

# ==================== FUNCIONES DE BASE DE DATOS ====================

def get_db_connection():
    """Obtiene una conexión a la base de datos"""
    try:
        connection = mysql.connector.connect(**DB_CONFIG)
        return connection
    except Error as e:
        print(f"Error conectando a MySQL: {e}")
        return None

def execute_query(query, params=None, fetch_one=False, fetch_all=False, commit=False):
    """Ejecuta una consulta SQL de forma segura"""
    connection = get_db_connection()
    if not connection:
        return None if not commit else False
    
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(query, params or ())
        if commit:
            connection.commit()
            return cursor.lastrowid
        if fetch_one:
            return cursor.fetchone()
        if fetch_all:
            return cursor.fetchall()
        return cursor.rowcount
    except Error as e:
        print(f"Error en consulta: {e}")
        if commit:
            connection.rollback()
        return None
    finally:
        cursor.close()
        connection.close()

# ==================== FUNCIONES DE VERIFICACIÓN ====================

def is_first_user():
    """Verifica si es el primer usuario en el sistema"""
    result = execute_query("SELECT COUNT(*) as total FROM empleados", fetch_one=True)
    return result['total'] == 0 if result else True

def can_register_employees(current_user_role):
    """Verifica si el usuario actual puede registrar empleados"""
    # Si no hay usuarios, cualquiera puede registrar (será admin)
    if is_first_user():
        return True
    # Si ya hay usuarios, solo los administradores pueden registrar
    return current_user_role == 'admin'

def get_all_admins():
    """Obtiene todos los administradores"""
    admins = execute_query(
        "SELECT ID_Empleado, Nombre FROM empleados WHERE Puesto = 'Administrador'",
        fetch_all=True
    )
    return admins or []

# ==================== DECORADOR DE AUTENTICACIÓN ====================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'No autenticado'}), 401
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            return jsonify({'error': 'Acceso denegado. Se requieren permisos de administrador'}), 403
        return f(*args, **kwargs)
    return decorated_function

# ==================== RUTAS DE VISTAS ====================

@app.route('/')
def index():
    """Página principal del sistema"""
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('index.html')

@app.route('/login')
def login_page():
    """Página de inicio de sesión"""
    if 'user_id' in session:
        return redirect(url_for('index'))
    return render_template('login.html')

# ==================== API DE VERIFICACIÓN ====================

@app.route('/api/check-admin', methods=['GET'])
def check_admin_exists():
    """Verifica si ya existe un administrador en el sistema"""
    try:
        result = execute_query(
            "SELECT COUNT(*) as total FROM empleados WHERE Puesto = 'Administrador'",
            fetch_one=True
        )
        has_admin = result['total'] > 0 if result else False
        
        # También verificar si hay usuarios de prueba precargados
        # Los usuarios de prueba Admin y Cajero1 se manejan en el frontend
        if not has_admin:
            # Verificar si hay algún usuario en la tabla (podría ser el primer registro)
            any_user = execute_query("SELECT COUNT(*) as total FROM empleados", fetch_one=True)
            has_admin = any_user['total'] > 0 if any_user else False
        
        return jsonify({'hasAdmin': has_admin})
    except Exception as e:
        print(f"Error verificando administrador: {e}")
        # Si hay error (tabla vacía), asumir que no hay admin
        return jsonify({'hasAdmin': False})
# ==================== API DE AUTENTICACIÓN ====================

@app.route('/api/register', methods=['POST'])
def register():
    """Registra un nuevo usuario/empleado"""
    try:
        data = request.json
        username = data.get('username', '').strip()
        password = data.get('password', '')
        puesto = data.get('puesto', 'Cajero')
        telefono = data.get('telefono', '')
        correo = data.get('correo', '')
        
        # Validaciones
        if not username or not password:
            return jsonify({'success': False, 'message': 'Usuario y contraseña son requeridos'}), 400
        
        if len(password) < 4:
            return jsonify({'success': False, 'message': 'La contraseña debe tener al menos 4 caracteres'}), 400
        
        # Verificar si el usuario ya existe
        existing = execute_query(
            "SELECT ID_Empleado, Puesto FROM empleados WHERE Nombre = %s",
            (username,), fetch_one=True
        )
        
        if existing:
            return jsonify({'success': False, 'message': 'El nombre de usuario ya existe'}), 400
        
        # Determinar si el primer usuario será administrador
        is_first = is_first_user()
        assigned_puesto = 'Administrador' if is_first else puesto
        
        # Verificar permisos si no es el primer usuario
        if not is_first:
            # Verificar si el usuario que intenta registrar está autenticado
            if 'user_id' not in session:
                return jsonify({'success': False, 'message': 'Debes iniciar sesión para registrar empleados'}), 401
            
            # Verificar si el usuario actual es administrador
            if session.get('role') != 'admin':
                return jsonify({'success': False, 'message': 'Solo los administradores pueden registrar nuevos empleados'}), 403
        
        # Hashear contraseña
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt)
        
        # Insertar nuevo empleado
        query = """
            INSERT INTO empleados (Nombre, Puesto, Telefono, Correo, Contraseña)
            VALUES (%s, %s, %s, %s, %s)
        """
        result = execute_query(query, (username, assigned_puesto, telefono, correo, hashed_password.decode('utf-8')), commit=True)
        
        if result:
            message = 'Administrador registrado exitosamente' if assigned_puesto == 'Administrador' else 'Empleado registrado exitosamente'
            return jsonify({'success': True, 'message': message, 'is_admin': assigned_puesto == 'Administrador'})
        else:
            return jsonify({'success': False, 'message': 'Error al registrar usuario'}), 500
            
    except Exception as e:
        print(f"Error en registro: {e}")
        return jsonify({'success': False, 'message': 'Error interno del servidor'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    """Inicia sesión de usuario"""
    try:
        data = request.json
        username = data.get('username', '').strip()
        password = data.get('password', '')
        
        if not username or not password:
            return jsonify({'success': False, 'message': 'Usuario y contraseña requeridos'}), 400
        
        # Primero verificar credenciales de prueba (por si la BD está vacía)
        if username == 'Admin' and password == 'admin123':
            session['user_id'] = 999
            session['username'] = 'Admin'
            session['role'] = 'admin'
            return jsonify({'success': True, 'role': 'admin', 'name': 'Admin'})
        elif username == 'Cajero1' and password == 'cajero123':
            session['user_id'] = 998
            session['username'] = 'Cajero1'
            session['role'] = 'cajero'
            return jsonify({'success': True, 'role': 'cajero', 'name': 'Cajero1'})
        
        # Buscar usuario en la base de datos
        user = execute_query(
            "SELECT ID_Empleado, Nombre, Puesto, Contraseña FROM empleados WHERE Nombre = %s",
            (username,), fetch_one=True
        )
        
        if not user:
            return jsonify({'success': False, 'message': 'Credenciales incorrectas'}), 401
        
        # Verificar contraseña con bcrypt
        stored_password = user['Contraseña']
        
        # Asegurarse de que stored_password sea bytes
        if isinstance(stored_password, str):
            stored_password = stored_password.encode('utf-8')
        
        try:
            if bcrypt.checkpw(password.encode('utf-8'), stored_password):
                session['user_id'] = user['ID_Empleado']
                session['username'] = user['Nombre']
                session['role'] = 'admin' if user['Puesto'] == 'Administrador' else 'cajero'
                return jsonify({'success': True, 'role': session['role'], 'name': user['Nombre']})
            else:
                return jsonify({'success': False, 'message': 'Credenciales incorrectas'}), 401
        except ValueError as e:
            print(f"Error verificando contraseña: {e}")
            return jsonify({'success': False, 'message': 'Error al verificar credenciales'}), 500
            
    except Exception as e:
        print(f"Error en login: {e}")
        return jsonify({'success': False, 'message': f'Error interno del servidor: {str(e)}'}), 500

@app.route('/api/me', methods=['GET'])
@login_required
def get_current_user():
    """Obtiene información del usuario actual"""
    return jsonify({
        'id': session['user_id'],
        'name': session['username'],
        'role': session['role']
    })

@app.route('/api/logout', methods=['POST'])
def logout():
    """Cierra la sesión del usuario"""
    session.clear()
    return jsonify({'success': True})

# ==================== API DE DASHBOARD ====================

@app.route('/api/dashboard', methods=['GET'])
@login_required
def get_dashboard_data():
    """Obtiene datos para el dashboard"""
    try:
        total_products = execute_query(
            "SELECT COUNT(*) as total FROM productos",
            fetch_one=True
        )
        
        low_stock = execute_query(
            "SELECT COUNT(*) as total FROM productos WHERE Cantidad_Disponible <= 10",
            fetch_one=True
        )
        
        expired_count = execute_query(
            "SELECT COUNT(*) as total FROM expirados",
            fetch_one=True
        )
        
        inventory_value = execute_query(
            "SELECT SUM(Precio_de_Venta * Cantidad_Disponible) as total FROM productos",
            fetch_one=True
        )
        
        return jsonify({
            'totalProducts': total_products['total'] if total_products else 0,
            'lowStock': low_stock['total'] if low_stock else 0,
            'expiredCount': expired_count['total'] if expired_count else 0,
            'inventoryValue': float(inventory_value['total']) if inventory_value and inventory_value['total'] else 0
        })
    except Exception as e:
        print(f"Error en dashboard: {e}")
        return jsonify({
            'totalProducts': 0,
            'lowStock': 0,
            'expiredCount': 0,
            'inventoryValue': 0
        })

# ==================== API DE PRODUCTOS ====================

@app.route('/api/products', methods=['GET'])
@login_required
def get_products():
    """Obtiene todos los productos"""
    query = """
        SELECT p.*, c.Nombre as Categoria, pr.Empresa as Proveedor
        FROM productos p
        LEFT JOIN categorias c ON p.ID_Categoria = c.ID_Categoria
        LEFT JOIN proveedores pr ON p.ID_Proveedor = pr.ID_Proveedor
        ORDER BY p.ID_Producto DESC
    """
    products = execute_query(query, fetch_all=True)
    return jsonify(products or [])

@app.route('/api/products/<int:product_id>', methods=['GET'])
@login_required
def get_product(product_id):
    """Obtiene un producto específico"""
    product = execute_query(
        "SELECT * FROM productos WHERE ID_Producto = %s",
        (product_id,), fetch_one=True
    )
    if product:
        return jsonify(product)
    return jsonify({'error': 'Producto no encontrado'}), 404

@app.route('/api/products/search', methods=['GET'])
@login_required
def search_products():
    """Busca productos por nombre o código de barras"""
    search_term = request.args.get('q', '')
    query = """
        SELECT * FROM productos 
        WHERE Nombre_del_producto LIKE %s OR Codigo_de_Barras LIKE %s
        ORDER BY Nombre_del_producto
    """
    search_pattern = f"%{search_term}%"
    products = execute_query(query, (search_pattern, search_pattern), fetch_all=True)
    return jsonify(products or [])

@app.route('/api/products/low-stock', methods=['GET'])
@login_required
def get_low_stock_products():
    """Obtiene productos con stock bajo (≤10)"""
    query = """
        SELECT ID_Producto, Nombre_del_producto, Codigo_de_Barras, Cantidad_Disponible
        FROM productos 
        WHERE Cantidad_Disponible <= 10
        ORDER BY Cantidad_Disponible ASC
    """
    products = execute_query(query, fetch_all=True)
    return jsonify(products or [])

@app.route('/api/products', methods=['POST'])
@login_required
def create_product():
    """Crea un nuevo producto"""
    try:
        data = request.json
        
        query = """
            INSERT INTO productos 
            (Codigo_de_Barras, Nombre_del_producto, ID_Categoria, ID_Proveedor, 
             Precio_de_Compra, Precio_de_Venta, Cantidad_Disponible, ID_Empleado, Fecha_de_Registro)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, CURDATE())
        """
        
        params = (
            data.get('codigo_barras'),
            data.get('nombre'),
            data.get('categoria_id') or None,
            data.get('proveedor_id') or None,
            data.get('precio_compra', 0),
            data.get('precio_venta', 0),
            data.get('cantidad', 0),
            session['user_id']
        )
        
        product_id = execute_query(query, params, commit=True)
        
        if product_id:
            return jsonify({'success': True, 'id': product_id, 'message': 'Producto creado exitosamente'})
        return jsonify({'error': 'Error al crear producto'}), 500
        
    except Exception as e:
        print(f"Error creando producto: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/products/<int:product_id>', methods=['PUT'])
@login_required
def update_product(product_id):
    """Actualiza un producto existente"""
    try:
        data = request.json
        
        query = """
            UPDATE productos 
            SET Codigo_de_Barras = %s,
                Nombre_del_producto = %s,
                ID_Categoria = %s,
                ID_Proveedor = %s,
                Precio_de_Compra = %s,
                Precio_de_Venta = %s,
                Cantidad_Disponible = %s,
                ID_Empleado = %s
            WHERE ID_Producto = %s
        """
        
        params = (
            data.get('codigo_barras'),
            data.get('nombre'),
            data.get('categoria_id') or None,
            data.get('proveedor_id') or None,
            data.get('precio_compra', 0),
            data.get('precio_venta', 0),
            data.get('cantidad', 0),
            session['user_id'],
            product_id
        )
        
        rows_affected = execute_query(query, params, commit=True)
        
        if rows_affected is not None:
            return jsonify({'success': True, 'message': 'Producto actualizado'})
        return jsonify({'error': 'Error al actualizar producto'}), 500
        
    except Exception as e:
        print(f"Error actualizando producto: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/products/<int:product_id>', methods=['DELETE'])
@login_required
def delete_product(product_id):
    """Elimina un producto"""
    try:
        rows_affected = execute_query(
            "DELETE FROM productos WHERE ID_Producto = %s",
            (product_id,), commit=True
        )
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Producto eliminado'})
        return jsonify({'error': 'Producto no encontrado'}), 404
        
    except Exception as e:
        print(f"Error eliminando producto: {e}")
        return jsonify({'error': str(e)}), 500

# ==================== API DE CATEGORÍAS ====================

@app.route('/api/categories', methods=['GET'])
@login_required
def get_categories():
    """Obtiene todas las categorías"""
    categories = execute_query("SELECT * FROM categorias ORDER BY Nombre", fetch_all=True)
    return jsonify(categories or [])

@app.route('/api/categories', methods=['POST'])
@admin_required
def create_category():
    """Crea una nueva categoría (solo admin)"""
    try:
        data = request.json
        name = data.get('nombre', '').strip()
        
        if not name:
            return jsonify({'error': 'Nombre de categoría requerido'}), 400
        
        category_id = execute_query(
            "INSERT INTO categorias (Nombre) VALUES (%s)",
            (name,), commit=True
        )
        
        if category_id:
            return jsonify({'success': True, 'id': category_id, 'message': 'Categoría creada'})
        return jsonify({'error': 'Error al crear categoría'}), 500
        
    except Exception as e:
        print(f"Error creando categoría: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/categories/<int:category_id>', methods=['DELETE'])
@admin_required
def delete_category(category_id):
    """Elimina una categoría (solo admin)"""
    try:
        rows_affected = execute_query(
            "DELETE FROM categorias WHERE ID_Categoria = %s",
            (category_id,), commit=True
        )
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Categoría eliminada'})
        return jsonify({'error': 'Categoría no encontrada'}), 404
        
    except Exception as e:
        print(f"Error eliminando categoría: {e}")
        return jsonify({'error': str(e)}), 500

# ==================== API DE PROVEEDORES ====================

@app.route('/api/suppliers', methods=['GET'])
@login_required
def get_suppliers():
    """Obtiene todos los proveedores"""
    suppliers = execute_query("SELECT * FROM proveedores ORDER BY Empresa", fetch_all=True)
    return jsonify(suppliers or [])

@app.route('/api/suppliers', methods=['POST'])
@admin_required
def create_supplier():
    """Crea un nuevo proveedor (solo admin)"""
    try:
        data = request.json
        
        query = """
            INSERT INTO proveedores (Empresa, Telefono, Direccion, Correo)
            VALUES (%s, %s, %s, %s)
        """
        params = (
            data.get('empresa', '').strip(),
            data.get('telefono', ''),
            data.get('direccion', ''),
            data.get('correo', '')
        )
        
        supplier_id = execute_query(query, params, commit=True)
        
        if supplier_id:
            return jsonify({'success': True, 'id': supplier_id, 'message': 'Proveedor creado'})
        return jsonify({'error': 'Error al crear proveedor'}), 500
        
    except Exception as e:
        print(f"Error creando proveedor: {e}")
        return jsonify({'error': str(e)}), 500

# ==================== API DE EMPLEADOS ====================

@app.route('/api/employees', methods=['GET'])
@admin_required
def get_employees():
    """Obtiene todos los empleados (solo admin)"""
    employees = execute_query(
        "SELECT ID_Empleado, Nombre, Puesto, Telefono, Correo FROM empleados ORDER BY Nombre",
        fetch_all=True
    )
    return jsonify(employees or [])

@app.route('/api/employees', methods=['POST'])
@admin_required
def create_employee():
    """Crea un nuevo empleado (solo admin)"""
    try:
        data = request.json
        nombre = data.get('nombre', '').strip()
        password = data.get('password', '')
        puesto = data.get('puesto', 'Cajero')
        telefono = data.get('telefono', '')
        correo = data.get('correo', '')
        
        if not nombre or not password:
            return jsonify({'error': 'Nombre y contraseña requeridos'}), 400
        
        if len(password) < 4:
            return jsonify({'error': 'La contraseña debe tener al menos 4 caracteres'}), 400
        
        # Verificar si el empleado ya existe
        existing = execute_query(
            "SELECT ID_Empleado FROM empleados WHERE Nombre = %s",
            (nombre,), fetch_one=True
        )
        
        if existing:
            return jsonify({'error': 'El nombre de usuario ya existe'}), 400
        
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt)
        
        query = """
            INSERT INTO empleados (Nombre, Puesto, Telefono, Correo, Contraseña)
            VALUES (%s, %s, %s, %s, %s)
        """
        params = (nombre, puesto, telefono, correo, hashed_password.decode('utf-8'))
        
        employee_id = execute_query(query, params, commit=True)
        
        if employee_id:
            return jsonify({'success': True, 'id': employee_id, 'message': 'Empleado creado'})
        return jsonify({'error': 'Error al crear empleado'}), 500
        
    except Exception as e:
        print(f"Error creando empleado: {e}")
        return jsonify({'error': str(e)}), 500
    
@app.route('/api/employees/<int:employee_id>/promote', methods=['PUT'])
@admin_required
def promote_employee(employee_id):
    """Asciende un empleado de Cajero a Administrador (solo admin)"""
    try:
        # Obtener el empleado actual
        employee = execute_query(
            "SELECT ID_Empleado, Puesto FROM empleados WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if not employee:
            return jsonify({'error': 'Empleado no encontrado'}), 404
        
        if employee['Puesto'] == 'Administrador':
            return jsonify({'error': 'El empleado ya es administrador'}), 400
        
        # Actualizar a administrador
        rows_affected = execute_query(
            "UPDATE empleados SET Puesto = 'Administrador' WHERE ID_Empleado = %s",
            (employee_id,), commit=True
        )
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Empleado ascendido a Administrador'})
        return jsonify({'error': 'Error al ascender empleado'}), 500
        
    except Exception as e:
        print(f"Error ascendiendo empleado: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/employees/<int:employee_id>/demote', methods=['PUT'])
@admin_required
def demote_employee(employee_id):
    """Cambia un Administrador a Cajero (solo admin) - No permite degradar al último admin"""
    try:
        # Obtener el empleado actual
        employee = execute_query(
            "SELECT ID_Empleado, Puesto FROM empleados WHERE ID_Empleado = %s",
            (employee_id,), fetch_one=True
        )
        
        if not employee:
            return jsonify({'error': 'Empleado no encontrado'}), 404
        
        # Verificar que no sea el único administrador
        if employee['Puesto'] == 'Administrador':
            admins = get_all_admins()
            if len(admins) <= 1:
                return jsonify({'error': 'No puedes degradar al único administrador del sistema'}), 400
        
        # Actualizar a cajero
        rows_affected = execute_query(
            "UPDATE empleados SET Puesto = 'Cajero' WHERE ID_Empleado = %s",
            (employee_id,), commit=True
        )
        
        if rows_affected and rows_affected > 0:
            return jsonify({'success': True, 'message': 'Empleado cambiado a Cajero'})
        return jsonify({'error': 'Error al cambiar puesto'}), 500
        
    except Exception as e:
        print(f"Error cambiando puesto: {e}")
        return jsonify({'error': str(e)}), 500    

# ==================== API DE MOVIMIENTOS ====================

@app.route('/api/movements', methods=['GET'])
@login_required
def get_movements():
    """Obtiene todos los movimientos de inventario"""
    query = """
        SELECT m.*, p.Nombre_del_producto as NombreProducto
        FROM movimientos_inventario m
        LEFT JOIN productos p ON m.ID_Producto = p.ID_Producto
        ORDER BY m.Fecha DESC
    """
    movements = execute_query(query, fetch_all=True)
    return jsonify(movements or [])

@app.route('/api/movements/product-list', methods=['GET'])
@login_required
def get_products_for_movement():
    """Obtiene lista de productos para movimientos"""
    products = execute_query(
        "SELECT ID_Producto, Nombre_del_producto, Cantidad_Disponible FROM productos ORDER BY Nombre_del_producto",
        fetch_all=True
    )
    return jsonify(products or [])

@app.route('/api/movements', methods=['POST'])
@login_required
def create_movement():
    """Registra un movimiento de inventario"""
    try:
        data = request.json
        
        # Obtener el producto actual
        product = execute_query(
            "SELECT Cantidad_Disponible FROM productos WHERE ID_Producto = %s",
            (data.get('producto_id'),), fetch_one=True
        )
        
        if not product:
            return jsonify({'error': 'Producto no encontrado'}), 404
        
        tipo = data.get('tipo')
        cantidad = int(data.get('cantidad', 0))
        
        if cantidad <= 0:
            return jsonify({'error': 'La cantidad debe ser mayor a 0'}), 400
        
        # Calcular nuevo stock
        if tipo == 'entrada':
            nueva_cantidad = product['Cantidad_Disponible'] + cantidad
        elif tipo == 'salida':
            if product['Cantidad_Disponible'] < cantidad:
                return jsonify({'error': 'Stock insuficiente'}), 400
            nueva_cantidad = product['Cantidad_Disponible'] - cantidad
        else:
            return jsonify({'error': 'Tipo de movimiento inválido'}), 400
        
        # Registrar movimiento
        query_movement = """
            INSERT INTO movimientos_inventario 
            (ID_Producto, Tipo, Cantidad, Motivo, Fecha, ID_Empleado)
            VALUES (%s, %s, %s, %s, CURDATE(), %s)
        """
        execute_query(query_movement, (
            data.get('producto_id'),
            tipo,
            cantidad,
            data.get('motivo', ''),
            session['user_id']
        ), commit=True)
        
        # Actualizar stock del producto
        execute_query(
            "UPDATE productos SET Cantidad_Disponible = %s WHERE ID_Producto = %s",
            (nueva_cantidad, data.get('producto_id')), commit=True
        )
        
        return jsonify({'success': True, 'message': 'Movimiento registrado'})
        
    except Exception as e:
        print(f"Error registrando movimiento: {e}")
        return jsonify({'error': str(e)}), 500

# ==================== API DE PRODUCTOS EXPIRADOS ====================

@app.route('/api/expired', methods=['GET'])
@login_required
def get_expired_products():
    """Obtiene productos expirados"""
    query = """
        SELECT e.*, p.Nombre_del_producto
        FROM expirados e
        LEFT JOIN productos p ON e.ID_Producto = p.ID_Producto
        ORDER BY e.Fecha_Caducidad DESC
    """
    expired = execute_query(query, fetch_all=True)
    return jsonify(expired or [])

@app.route('/api/expired', methods=['POST'])
@login_required
def register_expired():
    """Registra un producto como expirado"""
    try:
        data = request.json
        
        # Verificar que el producto existe y tiene suficiente stock
        product = execute_query(
            "SELECT Cantidad_Disponible FROM productos WHERE ID_Producto = %s",
            (data.get('producto_id'),), fetch_one=True
        )
        
        if not product:
            return jsonify({'error': 'Producto no encontrado'}), 404
        
        cantidad = int(data.get('cantidad', 0))
        
        if cantidad <= 0:
            return jsonify({'error': 'La cantidad debe ser mayor a 0'}), 400
        
        if product['Cantidad_Disponible'] < cantidad:
            return jsonify({'error': 'Stock insuficiente para registrar como expirado'}), 400
        
        query = """
            INSERT INTO expirados 
            (ID_Producto, Cantidad, Fecha_Caducidad, Fecha_Registro, ID_Empleado)
            VALUES (%s, %s, %s, CURDATE(), %s)
        """
        params = (
            data.get('producto_id'),
            cantidad,
            data.get('fecha_caducidad'),
            session['user_id']
        )
        
        expired_id = execute_query(query, params, commit=True)
        
        if expired_id:
            # Reducir el stock del producto
            execute_query(
                "UPDATE productos SET Cantidad_Disponible = Cantidad_Disponible - %s WHERE ID_Producto = %s",
                (cantidad, data.get('producto_id')), commit=True
            )
            return jsonify({'success': True, 'message': 'Producto registrado como expirado'})
        return jsonify({'error': 'Error al registrar producto expirado'}), 500
        
    except Exception as e:
        print(f"Error registrando expirado: {e}")
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)